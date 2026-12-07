package meta_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	_ "modernc.org/sqlite"
)

func openTestStore(t *testing.T) *meta.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "meta.db")
	st, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("st.Close: %v", err)
		}
	})
	return st
}

func TestSegmentsOverlapCompactionRetentionAndStorageBytes(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	segs := []model.SegmentMeta{
		// Tenant A logs segments across distinct windows:
		{ID: "seg-before", TenantID: "ten-a", Signal: model.SignalLogs, Level: 0, MinTS: 100, MaxTS: 199, MinSeq: 1, MaxSeq: 10, RowCount: 10, SizeBytes: 1000, ObjectKey: "a/1.parquet", IndexKey: "a/1.sbidx"},
		{ID: "seg-left-overlap", TenantID: "ten-a", Signal: model.SignalLogs, Level: 0, MinTS: 150, MaxTS: 200, MinSeq: 11, MaxSeq: 20, RowCount: 10, SizeBytes: 2000, ObjectKey: "a/2.parquet", IndexKey: "a/2.sbidx"},
		{ID: "seg-inside", TenantID: "ten-a", Signal: model.SignalLogs, Level: 0, MinTS: 220, MaxTS: 280, MinSeq: 21, MaxSeq: 30, RowCount: 10, SizeBytes: 3000, ObjectKey: "a/3.parquet", IndexKey: "a/3.sbidx"},
		{ID: "seg-enclosing", TenantID: "ten-a", Signal: model.SignalLogs, Level: 0, MinTS: 180, MaxTS: 350, MinSeq: 31, MaxSeq: 40, RowCount: 10, SizeBytes: 4000, ObjectKey: "a/4.parquet", IndexKey: "a/4.sbidx"},
		{ID: "seg-right-overlap", TenantID: "ten-a", Signal: model.SignalLogs, Level: 0, MinTS: 300, MaxTS: 400, MinSeq: 41, MaxSeq: 50, RowCount: 10, SizeBytes: 5000, ObjectKey: "a/5.parquet", IndexKey: "a/5.sbidx"},
		{ID: "seg-after", TenantID: "ten-a", Signal: model.SignalLogs, Level: 0, MinTS: 301, MaxTS: 500, MinSeq: 51, MaxSeq: 60, RowCount: 10, SizeBytes: 6000, ObjectKey: "a/6.parquet", IndexKey: "a/6.sbidx"},
		// Different signal for Tenant A:
		{ID: "seg-spans", TenantID: "ten-a", Signal: model.SignalSpans, Level: 0, MinTS: 220, MaxTS: 280, MinSeq: 1, MaxSeq: 5, RowCount: 5, SizeBytes: 500, ObjectKey: "a/s1.parquet", IndexKey: "a/s1.sbidx"},
		// Different tenant overlapping exact same timestamps:
		{ID: "seg-ten-b", TenantID: "ten-b", Signal: model.SignalLogs, Level: 0, MinTS: 210, MaxTS: 290, MinSeq: 1, MaxSeq: 99, RowCount: 99, SizeBytes: 99000, ObjectKey: "b/1.parquet", IndexKey: "b/1.sbidx"},
	}

	for _, s := range segs {
		if err := st.RegisterSegment(ctx, s); err != nil {
			t.Fatalf("RegisterSegment(%s): %v", s.ID, err)
		}
	}

	// Query window [200, 300] for ten-a logs:
	// Must satisfy segment.MaxTS >= 200 && segment.MinTS <= 300 for ten-a & logs only.
	got, err := st.ListSegments(ctx, "ten-a", model.SignalLogs, 200, 300)
	if err != nil {
		t.Fatalf("ListSegments: %v", err)
	}
	var gotIDs []string
	for _, s := range got {
		if s.TenantID != "ten-a" || s.Signal != model.SignalLogs {
			t.Fatalf("cross-tenant or cross-signal leak: %+v", s)
		}
		gotIDs = append(gotIDs, s.ID)
	}
	wantIDs := []string{"seg-left-overlap", "seg-enclosing", "seg-inside", "seg-right-overlap"}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("ListSegments IDs = %v, want %v", gotIDs, wantIDs)
	}

	// Verify TenantStorageBytes sums all signals strictly for ten-a: 1000+2000+3000+4000+5000+6000+500 = 21500.
	totalA, err := st.TenantStorageBytes(ctx, "ten-a")
	if err != nil {
		t.Fatalf("TenantStorageBytes(ten-a): %v", err)
	}
	if totalA != 21500 {
		t.Errorf("TenantStorageBytes(ten-a) = %d, want 21500", totalA)
	}

	// Atomic L0 -> L1 replacement: replace seg-left-overlap (2000) + seg-inside (3000) with l1-merged (2400).
	merged := model.SegmentMeta{
		ID:        "seg-l1-merged",
		TenantID:  "ten-a",
		Signal:    model.SignalLogs,
		Level:     1,
		MinTS:     150,
		MaxTS:     280,
		MinSeq:    11,
		MaxSeq:    30,
		RowCount:  20,
		SizeBytes: 2400,
		ObjectKey: "a/l1_merged.parquet",
		IndexKey:  "a/l1_merged.sbidx",
	}
	if err := st.ReplaceCompactedSegments(ctx, "ten-a", []string{"seg-left-overlap", "seg-inside"}, merged); err != nil {
		t.Fatalf("ReplaceCompactedSegments: %v", err)
	}

	// Re-attempting compaction on already-replaced segment IDs must fail atomically without inserting duplicate.
	dupMerged := merged
	dupMerged.ID = "seg-l1-dup"
	if err := st.ReplaceCompactedSegments(ctx, "ten-a", []string{"seg-left-overlap"}, dupMerged); err == nil {
		t.Fatalf("expected error replacing already-deleted segment, got nil")
	}

	// Storage bytes should now be 21500 - 2000 - 3000 + 2400 = 18900.
	totalAfterCompact, err := st.TenantStorageBytes(ctx, "ten-a")
	if err != nil {
		t.Fatalf("TenantStorageBytes after compact: %v", err)
	}
	if totalAfterCompact != 18900 {
		t.Errorf("TenantStorageBytes after compact = %d, want 18900", totalAfterCompact)
	}

	// Retention: ListExpiredSegments beforeTS = 290 should return seg-before (MaxTS 199) and seg-l1-merged (MaxTS 280).
	expired, err := st.ListExpiredSegments(ctx, "ten-a", model.SignalLogs, 290)
	if err != nil {
		t.Fatalf("ListExpiredSegments: %v", err)
	}
	if len(expired) != 2 || expired[0].ID != "seg-before" || expired[1].ID != "seg-l1-merged" {
		t.Fatalf("ListExpiredSegments = %+v, want [seg-before, seg-l1-merged]", expired)
	}

	if err := st.DeleteSegments(ctx, []string{"seg-before"}); err != nil {
		t.Fatalf("DeleteSegments: %v", err)
	}
	totalAfterDelete, err := st.TenantStorageBytes(ctx, "ten-a")
	if err != nil {
		t.Fatalf("TenantStorageBytes after delete: %v", err)
	}
	if totalAfterDelete != 17900 {
		t.Errorf("TenantStorageBytes after delete = %d, want 17900", totalAfterDelete)
	}
}

func TestTenantUserSessionAPIKeyAndSIEMCRUD(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// 1. Tenants
	ten := model.Tenant{ID: "t1", Slug: "acme", Name: "Acme Corp", QuotaBytes: 10 << 30, CreatedAt: 1000}
	if err := st.CreateTenant(ctx, ten); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	gotTen, err := st.GetTenant(ctx, "t1")
	if err != nil || gotTen.Slug != "acme" {
		t.Fatalf("GetTenant: %+v, %v", gotTen, err)
	}
	bySlug, err := st.GetTenantBySlug(ctx, "acme")
	if err != nil || bySlug.ID != "t1" {
		t.Fatalf("GetTenantBySlug: %+v, %v", bySlug, err)
	}
	if _, err := st.GetTenant(ctx, "missing"); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("GetTenant(missing) err = %v, want ErrNotFound", err)
	}
	allTenants, err := st.ListTenants(ctx)
	if err != nil || len(allTenants) != 1 {
		t.Fatalf("ListTenants: %+v, %v", allTenants, err)
	}

	// 2. Users & Sessions
	usr := model.User{ID: "u1", TenantID: "t1", Email: "secops@acme.io", PasswordHash: "$argon2id$...", Role: "admin", CreatedAt: 1001}
	if err := st.CreateUser(ctx, usr); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	gotUsr, err := st.GetUserByEmail(ctx, "secops@acme.io")
	if err != nil || gotUsr.ID != "u1" {
		t.Fatalf("GetUserByEmail: %+v, %v", gotUsr, err)
	}

	sess := model.Session{TokenHash: "hash123", UserID: "u1", TenantID: "t1", ExpiresAt: 9999, CreatedAt: 1002}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	gotSess, err := st.GetSession(ctx, "hash123")
	if err != nil || gotSess.UserID != "u1" {
		t.Fatalf("GetSession: %+v, %v", gotSess, err)
	}
	if err := st.DeleteSession(ctx, "hash123"); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, err := st.GetSession(ctx, "hash123"); !errors.Is(err, meta.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteSession, got %v", err)
	}

	// 3. API Keys
	keyRec := model.APIKey{
		ID:        "k1",
		TenantID:  "t1",
		Name:      "prod-otel",
		Prefix:    "sbx_ing_a1b2c3d4",
		KeyHash:   "deadbeef",
		Scope:     model.ScopeIngest,
		CreatedAt: 1003,
	}
	if err := st.CreateAPIKeyRecord(ctx, keyRec); err != nil {
		t.Fatalf("CreateAPIKeyRecord: %v", err)
	}
	byPrefix, err := st.ListAPIKeyRecordsByPrefix(ctx, "sbx_ing_a1b2c3d4")
	if err != nil || len(byPrefix) != 1 || byPrefix[0].ID != "k1" {
		t.Fatalf("ListAPIKeyRecordsByPrefix: %+v, %v", byPrefix, err)
	}
	if err := st.RevokeAPIKey(ctx, "t1", "k1"); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	forTenant, err := st.ListAPIKeysForTenant(ctx, "t1")
	if err != nil || len(forTenant) != 1 || forTenant[0].RevokedAt == 0 {
		t.Fatalf("ListAPIKeysForTenant after revoke: %+v, %v", forTenant, err)
	}

	// 4. Rules
	rule := model.RuleRecord{
		ID:        "rule-ssh",
		TenantID:  "t1",
		Name:      "SSH Brute Force",
		YAMLBody:  "title: SSH Brute Force\n",
		Enabled:   true,
		CreatedAt: 2000,
		UpdatedAt: 2000,
	}
	if err := st.UpsertRule(ctx, rule); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	rule.Enabled = false
	rule.UpdatedAt = 2005
	if err := st.UpsertRule(ctx, rule); err != nil {
		t.Fatalf("UpsertRule update: %v", err)
	}
	gotRule, err := st.GetRule(ctx, "t1", "rule-ssh")
	if err != nil || gotRule.Enabled {
		t.Fatalf("GetRule: %+v, %v", gotRule, err)
	}
	rules, err := st.ListRules(ctx, "t1")
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListRules: %+v, %v", rules, err)
	}
	if err := st.DeleteRule(ctx, "t1", "rule-ssh"); err != nil {
		t.Fatalf("DeleteRule: %v", err)
	}

	// 5. Security Signals & Dedup
	sig := model.SecuritySignal{
		ID:              "sig-1",
		TenantID:        "t1",
		Timestamp:       5000,
		RuleID:          "rule-ssh",
		RuleTitle:       "SSH Brute Force",
		Severity:        "high",
		DedupKey:        "t1:rule-ssh:198.51.100.9",
		Status:          model.SignalStatusOpen,
		MITRETactics:    []string{"credential-access"},
		MITRETechniques: []string{"T1110"},
		EntityType:      "ip",
		EntityID:        "198.51.100.9",
		Summary:         "12 failed SSH logins",
		MatchedLogSeqs:  []uint64{101, 102},
		MatchedTraceIDs: []string{"trace-abc"},
		Attrs:           map[string]string{"src_ip": "198.51.100.9"},
	}
	if err := st.InsertSignal(ctx, sig); err != nil {
		t.Fatalf("InsertSignal: %v", err)
	}
	dup, err := st.FindOpenDuplicateSignal(ctx, "t1", "t1:rule-ssh:198.51.100.9", 4500)
	if err != nil || dup == nil || dup.ID != "sig-1" {
		t.Fatalf("FindOpenDuplicateSignal: %+v, %v", dup, err)
	}
	if err := st.UpdateSignalStatus(ctx, "t1", "sig-1", model.SignalStatusBenign); err != nil {
		t.Fatalf("UpdateSignalStatus: %v", err)
	}
	dupAfterBenign, err := st.FindOpenDuplicateSignal(ctx, "t1", "t1:rule-ssh:198.51.100.9", 4500)
	if err != nil || dupAfterBenign != nil {
		t.Fatalf("expected nil duplicate after marking benign, got %+v, %v", dupAfterBenign, err)
	}
	listedSigs, err := st.ListSignals(ctx, "t1", meta.SignalFilter{Status: model.SignalStatusBenign, Limit: 10})
	if err != nil || len(listedSigs) != 1 || !reflect.DeepEqual(listedSigs[0].MatchedLogSeqs, []uint64{101, 102}) {
		t.Fatalf("ListSignals: %+v, %v", listedSigs, err)
	}

	// 6. Cases & Comments
	cs := model.Case{
		ID:        "case-1",
		TenantID:  "t1",
		Title:     "Investigate 198.51.100.9",
		Severity:  "high",
		Status:    model.CaseStatusOpen,
		SignalIDs: []string{"sig-1"},
		TraceIDs:  []string{"trace-abc"},
		IOCTags:   []string{"198.51.100.9"},
		CreatedAt: 6000,
		UpdatedAt: 6000,
	}
	if err := st.CreateCase(ctx, cs); err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	if err := st.UpdateCaseStatus(ctx, "t1", "case-1", model.CaseStatusInvestigating); err != nil {
		t.Fatalf("UpdateCaseStatus: %v", err)
	}
	gotCase, err := st.GetCase(ctx, "t1", "case-1")
	if err != nil || gotCase.Status != model.CaseStatusInvestigating {
		t.Fatalf("GetCase: %+v, %v", gotCase, err)
	}
	if err := st.AddCaseComment(ctx, model.CaseComment{
		ID: "c-1", CaseID: "case-1", TenantID: "t1", Author: "secops@acme.io", Body: "Blocked at firewall", CreatedAt: 6010,
	}); err != nil {
		t.Fatalf("AddCaseComment: %v", err)
	}
	comments, err := st.ListCaseComments(ctx, "t1", "case-1")
	if err != nil || len(comments) != 1 || comments[0].Body != "Blocked at firewall" {
		t.Fatalf("ListCaseComments: %+v, %v", comments, err)
	}
	cases, err := st.ListCases(ctx, "t1")
	if err != nil || len(cases) != 1 {
		t.Fatalf("ListCases: %+v, %v", cases, err)
	}

	// 7. Entity Risk & Checkpoints
	if err := st.UpsertEntityRisk(ctx, model.EntityRisk{
		TenantID: "t1", EntityType: "ip", EntityID: "198.51.100.9", Score: 75.5, SignalCount: 2, LastSeenTS: 5000, RecentRules: []string{"rule-ssh"}, UpdatedAt: 5000,
	}); err != nil {
		t.Fatalf("UpsertEntityRisk 1: %v", err)
	}
	if err := st.UpsertEntityRisk(ctx, model.EntityRisk{
		TenantID: "t1", EntityType: "user", EntityID: "root", Score: 120.0, SignalCount: 3, LastSeenTS: 5100, RecentRules: []string{"rule-sudo"}, UpdatedAt: 5100,
	}); err != nil {
		t.Fatalf("UpsertEntityRisk 2: %v", err)
	}
	topRisks, err := st.ListTopEntityRisks(ctx, "t1", 5)
	if err != nil || len(topRisks) != 2 || topRisks[0].EntityID != "root" {
		t.Fatalf("ListTopEntityRisks: %+v, %v", topRisks, err)
	}

	if err := st.SaveRuleCheckpoint(ctx, "t1", "rule-ssh", []byte(`{"buckets":3}`), 7000); err != nil {
		t.Fatalf("SaveRuleCheckpoint: %v", err)
	}
	ckpts, err := st.LoadRuleCheckpoints(ctx, "t1")
	if err != nil || string(ckpts["rule-ssh"]) != `{"buckets":3}` {
		t.Fatalf("LoadRuleCheckpoints: %+v, %v", ckpts, err)
	}
}

func TestConcurrentWritersAndReadersRaceFree(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	const workers = 24
	var wg sync.WaitGroup
	errCh := make(chan error, workers*4)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			seg := model.SegmentMeta{
				ID:        fmt.Sprintf("seg-%d", id),
				TenantID:  "ten-concurrent",
				Signal:    model.SignalLogs,
				Level:     0,
				MinTS:     int64(id * 10),
				MaxTS:     int64(id*10 + 50),
				MinSeq:    uint64(id),
				MaxSeq:    uint64(id),
				RowCount:  1,
				SizeBytes: 128,
				ObjectKey: fmt.Sprintf("seg-%d.parquet", id),
				IndexKey:  fmt.Sprintf("seg-%d.sbidx", id),
			}
			if err := st.RegisterSegment(ctx, seg); err != nil {
				errCh <- fmt.Errorf("RegisterSegment(%d): %w", id, err)
				return
			}
			if _, err := st.ListSegments(ctx, "ten-concurrent", model.SignalLogs, 0, 10000); err != nil {
				errCh <- fmt.Errorf("ListSegments(%d): %w", id, err)
				return
			}
			if err := st.SaveRuleCheckpoint(ctx, "ten-concurrent", fmt.Sprintf("r-%d", id%4), []byte(`{}`), int64(id)); err != nil {
				errCh <- fmt.Errorf("SaveRuleCheckpoint(%d): %w", id, err)
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent error: %v", err)
	}

	bytesUsed, err := st.TenantStorageBytes(ctx, "ten-concurrent")
	if err != nil {
		t.Fatalf("TenantStorageBytes: %v", err)
	}
	if want := int64(workers * 128); bytesUsed != want {
		t.Fatalf("TenantStorageBytes = %d, want %d", bytesUsed, want)
	}
}

func TestScanMigrationAndNativeASFFResolution(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "meta.db")

	st1, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open (1): %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("st1.Close: %v", err)
	}

	// Opening a second time must re-run migrations cleanly and idempotently.
	st, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open (2): %v", err)
	}
	defer st.Close()

	// Insert two open ASFF misconfig findings carrying new v1.6 columns.
	res1, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Scanner:      "aws-security-hub",
		Format:       "asff",
		ArtifactType: "cloud",
		Target:       "aws:eu-west-1",
		Environment:  "prod",
	}, []model.ScanFinding{
		{
			Fingerprint:      "fp-asff-rds",
			Scanner:          "aws-security-hub",
			Category:         model.FindingCategoryMisconfig,
			RuleID:           "RDS.2",
			Title:            "RDS DB instance should prohibit public access",
			Severity:         "critical",
			CodeSnippet:      "publicly_accessible = true",
			SnippetStartLine: 28,
			EndpointURL:      "https://rds.eu-west-1.amazonaws.com",
			ResourceID:       "arn:aws:rds:eu-west-1:123456789012:db:orders-prod",
			Remediation:      "Set publicly_accessible = false on RDS DB instance.",
		},
		{
			Fingerprint: "fp-asff-s3",
			Scanner:     "aws-security-hub",
			Category:    model.FindingCategoryMisconfig,
			RuleID:      "S3.1",
			Title:       "S3 Block Public Access should be enabled",
			Severity:    "high",
			ResourceID:  "arn:aws:s3:::acme-backups",
		},
		{
			Fingerprint: "fp-asff-keep",
			Scanner:     "aws-security-hub",
			Category:    model.FindingCategoryMisconfig,
			RuleID:      "IAM.1",
			Title:       "Unrelated open IAM finding",
			Severity:    "medium",
			ResourceID:  "arn:aws:iam::123456789012:policy/legacy",
		},
	}, false, nil)
	if err != nil {
		t.Fatalf("RecordScanRunWithGate (1): %v", err)
	}
	if res1.Run.ArtifactType != "cloud" || len(res1.Findings) != 3 {
		t.Fatalf("unexpected run 1 result: %+v", res1)
	}

	got, err := st.GetScanFinding(ctx, "t1", res1.Findings[0].ID)
	if err != nil {
		t.Fatalf("GetScanFinding: %v", err)
	}
	if got.CodeSnippet != "publicly_accessible = true" ||
		got.SnippetStartLine != 28 ||
		got.EndpointURL != "https://rds.eu-west-1.amazonaws.com" ||
		got.ResourceID != "arn:aws:rds:eu-west-1:123456789012:db:orders-prod" ||
		got.Remediation != "Set publicly_accessible = false on RDS DB instance." {
		t.Fatalf("new finding columns did not round-trip: %+v", got)
	}

	// Second incremental ASFF upload with reconcile=false:
	// - fp-asff-rds carries native IncomingStatus=resolved (ARCHIVED / PASSED)
	// - fp-asff-s3 carries native IncomingStatus=false_positive (SUPPRESSED)
	// - fp-asff-keep is omitted and must stay open because reconcile=false
	res2, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Scanner:      "aws-security-hub",
		Format:       "asff",
		ArtifactType: "cloud",
		Target:       "aws:eu-west-1",
		Environment:  "prod",
	}, []model.ScanFinding{
		{
			Fingerprint:    "fp-asff-rds",
			Scanner:        "aws-security-hub",
			Category:       model.FindingCategoryMisconfig,
			RuleID:         "RDS.2",
			Title:          "RDS DB instance should prohibit public access",
			Severity:       "critical",
			IncomingStatus: model.FindingStatusResolved,
		},
		{
			Fingerprint:    "fp-asff-s3",
			Scanner:        "aws-security-hub",
			Category:       model.FindingCategoryMisconfig,
			RuleID:         "S3.1",
			Title:          "S3 Block Public Access should be enabled",
			Severity:       "high",
			IncomingStatus: model.FindingStatusFalsePositive,
		},
	}, false, nil)
	if err != nil {
		t.Fatalf("RecordScanRunWithGate (2): %v", err)
	}
	if res2.Run.ResolvedFindings != 1 {
		t.Fatalf("expected ResolvedFindings=1 from native ASFF resolution, got %d", res2.Run.ResolvedFindings)
	}

	all, err := st.ListScanFindings(ctx, "t1", model.FindingFilter{Status: "all"})
	if err != nil {
		t.Fatalf("ListScanFindings: %v", err)
	}
	byFP := make(map[string]model.ScanFinding, len(all))
	for _, f := range all {
		byFP[f.Fingerprint] = f
	}
	if byFP["fp-asff-rds"].Status != model.FindingStatusResolved || byFP["fp-asff-rds"].ResolvedAt == 0 {
		t.Fatalf("expected fp-asff-rds resolved with resolved_at, got %+v", byFP["fp-asff-rds"])
	}
	if byFP["fp-asff-s3"].Status != model.FindingStatusFalsePositive {
		t.Fatalf("expected fp-asff-s3 false_positive, got %+v", byFP["fp-asff-s3"])
	}
	if byFP["fp-asff-keep"].Status != model.FindingStatusOpen {
		t.Fatalf("expected unrelated fp-asff-keep to stay open, got %+v", byFP["fp-asff-keep"])
	}
}

func TestNonRepoNucleiScopedReconciliation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// Seed prod Nuclei (2 findings), staging Nuclei (1 finding), and prod Prowler (1 finding) — all with repo="".
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Scanner:      "nuclei",
		Format:       "nuclei",
		ArtifactType: "dast",
		Target:       "https://api.acme.test",
		Environment:  "prod",
	}, []model.ScanFinding{
		{Fingerprint: "fp-nuc-prod-1", Scanner: "nuclei", Category: model.FindingCategoryDAST, RuleID: "sqli-orders", Title: "SQLi", Severity: "critical", EndpointURL: "https://api.acme.test/v1/orders"},
		{Fingerprint: "fp-nuc-prod-2", Scanner: "nuclei", Category: model.FindingCategoryDAST, RuleID: "cors-wild", Title: "CORS", Severity: "medium", EndpointURL: "https://api.acme.test/v1/health"},
	}, false, nil); err != nil {
		t.Fatalf("seed prod nuclei: %v", err)
	}
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Scanner:      "nuclei",
		Format:       "nuclei",
		ArtifactType: "dast",
		Target:       "https://api.acme.test",
		Environment:  "staging",
	}, []model.ScanFinding{
		{Fingerprint: "fp-nuc-stg-1", Scanner: "nuclei", Category: model.FindingCategoryDAST, RuleID: "sqli-orders", Title: "SQLi", Severity: "critical", EndpointURL: "https://api.acme.test/v1/orders"},
	}, false, nil); err != nil {
		t.Fatalf("seed staging nuclei: %v", err)
	}
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Scanner:      "prowler",
		Format:       "prowler",
		ArtifactType: "cloud",
		Target:       "https://api.acme.test",
		Environment:  "prod",
	}, []model.ScanFinding{
		{Fingerprint: "fp-prowler-prod-1", Scanner: "prowler", Category: model.FindingCategoryMisconfig, RuleID: "rds-public", Title: "RDS Public", Severity: "high"},
	}, false, nil); err != nil {
		t.Fatalf("seed prod prowler: %v", err)
	}

	// Partial sweep with reconcile=false keeps fp-nuc-prod-1 open even though omitted.
	if _, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Scanner:      "nuclei",
		Format:       "nuclei",
		ArtifactType: "dast",
		Target:       "https://api.acme.test",
		Environment:  "prod",
	}, []model.ScanFinding{
		{Fingerprint: "fp-nuc-prod-2", Scanner: "nuclei", Category: model.FindingCategoryDAST, RuleID: "cors-wild", Title: "CORS", Severity: "medium"},
	}, false, nil); err != nil {
		t.Fatalf("partial nuclei sweep: %v", err)
	}
	openProd, err := st.ListScanFindings(ctx, "t1", model.FindingFilter{Status: "open", Scanner: "nuclei"})
	if err != nil || len(openProd) != 3 {
		t.Fatalf("expected 3 open nuclei findings after reconcile=false, got %d (err=%v)", len(openProd), err)
	}

	// Full sweep with reconcile=true resolves ONLY absent (nuclei, https://api.acme.test, prod) findings.
	resFull, err := st.RecordScanRunWithGate(ctx, "t1", model.ScanRun{
		Scanner:      "nuclei",
		Format:       "nuclei",
		ArtifactType: "dast",
		Target:       "https://api.acme.test",
		Environment:  "prod",
	}, []model.ScanFinding{
		{Fingerprint: "fp-nuc-prod-2", Scanner: "nuclei", Category: model.FindingCategoryDAST, RuleID: "cors-wild", Title: "CORS", Severity: "medium"},
	}, true, nil)
	if err != nil {
		t.Fatalf("full nuclei sweep: %v", err)
	}
	if resFull.Run.ResolvedFindings != 1 {
		t.Fatalf("expected ResolvedFindings=1, got %d", resFull.Run.ResolvedFindings)
	}

	all, err := st.ListScanFindings(ctx, "t1", model.FindingFilter{Status: "all"})
	if err != nil {
		t.Fatalf("ListScanFindings: %v", err)
	}
	byFP := make(map[string]model.ScanFinding, len(all))
	for _, f := range all {
		byFP[f.Fingerprint] = f
	}
	if byFP["fp-nuc-prod-1"].Status != model.FindingStatusResolved {
		t.Fatalf("expected fp-nuc-prod-1 resolved, got %s", byFP["fp-nuc-prod-1"].Status)
	}
	if byFP["fp-nuc-prod-2"].Status != model.FindingStatusOpen {
		t.Fatalf("expected fp-nuc-prod-2 open, got %s", byFP["fp-nuc-prod-2"].Status)
	}
	if byFP["fp-nuc-stg-1"].Status != model.FindingStatusOpen {
		t.Fatalf("expected staging finding to remain open, got %s", byFP["fp-nuc-stg-1"].Status)
	}
	if byFP["fp-prowler-prod-1"].Status != model.FindingStatusOpen {
		t.Fatalf("expected prowler finding to remain open, got %s", byFP["fp-prowler-prod-1"].Status)
	}
}

func TestLegacyTenantSettingsSchemaCompat(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "meta.db")

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	legacyDDL := `
CREATE TABLE tenants (
	id          TEXT PRIMARY KEY,
	slug        TEXT NOT NULL UNIQUE,
	name        TEXT NOT NULL,
	quota_bytes INTEGER NOT NULL DEFAULT 10737418240,
	is_demo     INTEGER NOT NULL DEFAULT 0,
	created_at  INTEGER NOT NULL
);
CREATE TABLE tenant_settings (
	tenant_id              TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
	retention_logs_days    INTEGER NOT NULL DEFAULT 30,
	retention_spans_days   INTEGER NOT NULL DEFAULT 30,
	retention_metrics_days INTEGER NOT NULL DEFAULT 90,
	onboarding_completed   INTEGER NOT NULL DEFAULT 0,
	k2_consume_enabled     INTEGER NOT NULL DEFAULT 0,
	k2_stream_id           TEXT NOT NULL DEFAULT '',
	k2_endpoint            TEXT NOT NULL DEFAULT '',
	k2_subscription        TEXT NOT NULL DEFAULT '',
	k2_start_at            TEXT NOT NULL DEFAULT 'latest',
	k2_token_enc           TEXT NOT NULL DEFAULT '',
	k2_produce_enabled     INTEGER NOT NULL DEFAULT 0,
	k2_mirror_signals_json TEXT NOT NULL DEFAULT '["signals","stories"]',
	updated_at             INTEGER NOT NULL DEFAULT 0
);
INSERT INTO tenants (id, slug, name, quota_bytes, is_demo, created_at)
VALUES ('legacy-ten-1', 'legacy-1', 'Legacy One', 10737418240, 0, 1000),
       ('legacy-ten-2', 'legacy-2', 'Legacy Two', 10737418240, 0, 1000);
INSERT INTO tenant_settings (
	tenant_id, retention_logs_days, retention_spans_days, retention_metrics_days,
	onboarding_completed, k2_consume_enabled, k2_stream_id, k2_endpoint,
	k2_subscription, k2_start_at, k2_token_enc, k2_produce_enabled,
	k2_mirror_signals_json, updated_at
) VALUES (
	'legacy-ten-1', 14, 7, 60,
	1, 1, 'stream-legacy-1', 'https://stream.example.invalid',
	'sub-legacy', 'earliest', 'enc:v1:deadbeef', 1,
	'["logs","signals"]', 2000
);`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy schema: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	st, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open on legacy schema: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("st.Close: %v", err)
		}
	}()

	got1, err := st.GetTenantSettings(ctx, "legacy-ten-1")
	if err != nil {
		t.Fatalf("GetTenantSettings legacy-ten-1: %v", err)
	}
	if got1.RetentionLogsDays != 14 || got1.RetentionSpansDays != 7 || got1.RetentionMetricsDays != 60 || !got1.OnboardingCompleted {
		t.Fatalf("unexpected legacy-ten-1 settings: %+v", got1)
	}

	// Update existing row on legacy table.
	if _, err := st.UpsertTenantSettings(ctx, model.TenantSettings{
		TenantID:             "legacy-ten-1",
		RetentionLogsDays:    45,
		RetentionSpansDays:   21,
		RetentionMetricsDays: 120,
		OnboardingCompleted:  false,
	}); err != nil {
		t.Fatalf("UpsertTenantSettings update legacy-ten-1: %v", err)
	}
	got1After, err := st.GetTenantSettings(ctx, "legacy-ten-1")
	if err != nil {
		t.Fatalf("GetTenantSettings after update: %v", err)
	}
	if got1After.RetentionLogsDays != 45 || got1After.RetentionSpansDays != 21 || got1After.RetentionMetricsDays != 120 || got1After.OnboardingCompleted {
		t.Fatalf("unexpected updated legacy-ten-1 settings: %+v", got1After)
	}

	// Insert new row into legacy table containing k2_* columns with defaults.
	if _, err := st.UpsertTenantSettings(ctx, model.TenantSettings{
		TenantID:             "legacy-ten-2",
		RetentionLogsDays:    30,
		RetentionSpansDays:   15,
		RetentionMetricsDays: 90,
		OnboardingCompleted:  true,
	}); err != nil {
		t.Fatalf("UpsertTenantSettings insert legacy-ten-2: %v", err)
	}
	got2, err := st.GetTenantSettings(ctx, "legacy-ten-2")
	if err != nil {
		t.Fatalf("GetTenantSettings legacy-ten-2: %v", err)
	}
	if got2.RetentionLogsDays != 30 || got2.RetentionSpansDays != 15 || got2.RetentionMetricsDays != 90 || !got2.OnboardingCompleted {
		t.Fatalf("unexpected legacy-ten-2 settings: %+v", got2)
	}
}

func TestScanDefaultBranchScopingPaginationAndMigrationDedup(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	for _, br := range []struct {
		name  string
		rules []string
	}{
		{name: "main", rules: []string{"GO-2025-0001", "GO-2025-0002"}},
		{name: "feat/a", rules: []string{"GO-2025-0001", "GO-2025-0002"}},
		{name: "feat/b", rules: []string{"GO-2025-0001", "GO-2025-0002"}},
	} {
		var inc []model.ScanFinding
		for _, rule := range br.rules {
			inc = append(inc, model.ScanFinding{
				Fingerprint: fmt.Sprintf("govuln:%s:%s", br.name, rule),
				Scanner:     "govulncheck",
				Category:    model.FindingCategorySAST,
				RuleID:      rule,
				CVE:         rule,
				Title:       "Stdlib vulnerability " + rule,
				Severity:    "high",
				FilePath:    "go.mod",
				StartLine:   1,
				Repo:        "acme/app",
				Branch:      br.name,
			})
		}
		if _, err := st.RecordScanRun(ctx, "default", model.ScanRun{
			Timestamp: 1764350000000000000,
			Scanner:   "govulncheck",
			Format:    "sarif",
			Repo:      "acme/app",
			Branch:    br.name,
		}, inc, true); err != nil {
			t.Fatalf("RecordScanRun(%s): %v", br.name, err)
		}
	}

	sumDefault, err := st.GetScanSummary(ctx, "default")
	if err != nil {
		t.Fatalf("GetScanSummary(default): %v", err)
	}
	if sumDefault.BranchScope != "default" {
		t.Fatalf("expected BranchScope=default, got %q", sumDefault.BranchScope)
	}
	if sumDefault.OpenFindings != 2 {
		t.Fatalf("expected 2 open findings on default branch, got %d", sumDefault.OpenFindings)
	}
	if sumDefault.DefaultBranches["acme/app"] != "main" {
		t.Fatalf("expected DefaultBranches[acme/app]=main, got %q", sumDefault.DefaultBranches["acme/app"])
	}
	if len(sumDefault.Branches) != 3 {
		t.Fatalf("expected 3 branches listed, got %v", sumDefault.Branches)
	}

	sumAll, err := st.GetScanSummaryForBranch(ctx, "default", "all")
	if err != nil {
		t.Fatalf("GetScanSummaryForBranch(all): %v", err)
	}
	if sumAll.OpenFindings != 6 {
		t.Fatalf("expected 6 open findings across all branches, got %d", sumAll.OpenFindings)
	}

	sumFeatA, err := st.GetScanSummaryForBranch(ctx, "default", "feat/a")
	if err != nil {
		t.Fatalf("GetScanSummaryForBranch(feat/a): %v", err)
	}
	if sumFeatA.OpenFindings != 2 {
		t.Fatalf("expected 2 open findings on feat/a, got %d", sumFeatA.OpenFindings)
	}

	totalDefault, err := st.CountScanFindings(ctx, "default", model.FindingFilter{Status: "open", Branch: "default"})
	if err != nil {
		t.Fatalf("CountScanFindings: %v", err)
	}
	if totalDefault != 2 {
		t.Fatalf("expected totalDefault=2, got %d", totalDefault)
	}

	page0, err := st.ListScanFindings(ctx, "default", model.FindingFilter{Status: "open", Branch: "default", Limit: 1, Offset: 0})
	if err != nil {
		t.Fatalf("ListScanFindings page 0: %v", err)
	}
	page1, err := st.ListScanFindings(ctx, "default", model.FindingFilter{Status: "open", Branch: "default", Limit: 1, Offset: 1})
	if err != nil {
		t.Fatalf("ListScanFindings page 1: %v", err)
	}
	if len(page0) != 1 || len(page1) != 1 || page0[0].ID == page1[0].ID {
		t.Fatalf("expected 2 non-overlapping paginated findings, got %+v and %+v", page0, page1)
	}

	// Simulate legacy duplicate open findings across target=fs (occurrences=2) and target=deploy-config (occurrences=3).
	dupItem := func(fp, target string, occ int) {
		for i := 0; i < occ; i++ {
			if _, err := st.RecordScanRun(ctx, "default", model.ScanRun{
				Timestamp: 1764350100000000000 + int64(i),
				Scanner:   "trivy",
				Format:    "trivy",
				Repo:      "acme/app",
				Branch:    "main",
				Target:    target,
			}, []model.ScanFinding{{
				Fingerprint: fp,
				Scanner:     "trivy",
				Category:    model.FindingCategoryIaC,
				RuleID:      "DS002",
				Title:       "Image user should not be root",
				Severity:    "high",
				FilePath:    "deploy/docker/Dockerfile",
				StartLine:   1,
				Repo:        "acme/app",
				Branch:      "main",
				Target:      target,
			}}, false); err != nil {
				t.Fatalf("RecordScanRun dup(%s): %v", target, err)
			}
		}
	}
	dupItem("legacy-fp-fs", "fs", 2)
	dupItem("legacy-fp-cfg", "deploy-config", 3)

	merged, err := st.DeduplicateRepoFindings(ctx)
	if err != nil {
		t.Fatalf("DeduplicateRepoFindings: %v", err)
	}
	if merged != 1 {
		t.Fatalf("expected merged=1, got %d", merged)
	}
	remaining, err := st.ListScanFindings(ctx, "default", model.FindingFilter{Repo: "acme/app", Branch: "main", Scanner: "trivy"})
	if err != nil {
		t.Fatalf("ListScanFindings post-dedup: %v", err)
	}
	if len(remaining) != 1 {
		t.Fatalf("expected 1 deduplicated trivy finding, got %d", len(remaining))
	}
	if remaining[0].Occurrences != 5 {
		t.Fatalf("expected merged occurrences=5 (2+3), got %d", remaining[0].Occurrences)
	}
}
