package meta_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	_ "modernc.org/sqlite"
)

func TestAuditHashChainTamperDetection(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "meta.db")
	st, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	defer st.Close()

	// Append 4 chained entries for tenant-a (including secrets & ?token= to prove scrubbing happens before hashing).
	entries := []model.AuditLog{
		{
			TenantID:     "tenant-a",
			ActorType:    "user",
			ActorID:      "u-owner",
			ActorName:    "owner@acme.io",
			Role:         model.RoleOwner,
			Action:       "auth.login",
			ResourceType: "session",
			ResourceID:   "https://app.acme.io/ws?token=sbx_ses_supersecret1234567890&foo=bar",
			Status:       "ok",
			AfterJSON:    `{"password":"my-clear-password","api_key":"sbx_adm_abcdef0123456789abcdef","ok":true}`,
		},
		{
			TenantID:     "tenant-a",
			ActorType:    "agent",
			ActorID:      "agt-1",
			ActorName:    "secops-bot",
			Role:         "triage",
			Action:       "mcp.siembox_triage_story",
			ResourceType: "attack_story",
			ResourceID:   "story-42",
			Status:       "ok",
			BeforeJSON:   `{"status":"open"}`,
			AfterJSON:    `{"status":"investigating","webhook":"https://hooks.slack.com/services/T111/B222/SecretHookTok"}`,
		},
		{
			TenantID:     "tenant-a",
			ActorType:    "user",
			ActorID:      "u-owner",
			ActorName:    "owner@acme.io",
			Role:         model.RoleOwner,
			Action:       "user.create",
			ResourceType: "user",
			ResourceID:   "u-analyst",
			Status:       "ok",
			AfterJSON:    `{"email":"analyst@acme.io","role":"analyst"}`,
		},
	}

	var prevHash = meta.GenesisAuditHash
	for i, e := range entries {
		saved, err := st.AppendAuditLog(ctx, e)
		if err != nil {
			t.Fatalf("AppendAuditLog[%d]: %v", i, err)
		}
		if saved.Seq != int64(i+1) {
			t.Fatalf("seq[%d] = %d, want %d", i, saved.Seq, i+1)
		}
		if saved.PrevHash != prevHash {
			t.Fatalf("prev_hash[%d] = %q, want %q", i, saved.PrevHash, prevHash)
		}
		prevHash = saved.EntryHash
	}

	// Verify secrets and ?token= were scrubbed before hashing and storing.
	listed, err := st.ListAuditLogs(ctx, "tenant-a", model.AuditFilter{Limit: 10})
	if err != nil || len(listed) != 3 {
		t.Fatalf("ListAuditLogs: len=%d err=%v", len(listed), err)
	}
	for _, rec := range listed {
		blob := rec.ResourceID + " " + rec.BeforeJSON + " " + rec.AfterJSON
		for _, leaked := range []string{"supersecret1234567890", "my-clear-password", "sbx_adm_abcdef0123456789abcdef", "SecretHookTok"} {
			if strings.Contains(blob, leaked) {
				t.Fatalf("AUDIT SECRET LEAK: %q found in seq=%d: %s", leaked, rec.Seq, blob)
			}
		}
	}

	// Intact chain must verify cleanly from genesis seq=1.
	res, err := st.VerifyAuditChain(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !res.Valid || res.CheckedEntries != 3 || res.BrokenAtSeq != 0 {
		t.Fatalf("expected valid chain of 3, got %+v", res)
	}

	// PruneCommandState must NEVER prune audit_logs.
	if err := st.PruneCommandState(ctx, time.Now().Add(365*24*time.Hour).UnixNano()); err != nil {
		t.Fatalf("PruneCommandState: %v", err)
	}
	resAfterPrune, err := st.VerifyAuditChain(ctx, "tenant-a")
	if err != nil || !resAfterPrune.Valid || resAfterPrune.CheckedEntries != 3 {
		t.Fatalf("audit_logs must never be pruned, got %+v (err=%v)", resAfterPrune, err)
	}

	// Tamper with seq=2 directly in SQLite (bypassing Store) -> VerifyAuditChain MUST detect tamper at seq=2!
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	defer rawDB.Close()

	if _, err := rawDB.Exec(`UPDATE audit_logs SET status = 'benign' WHERE tenant_id = 'tenant-a' AND seq = 2`); err != nil {
		t.Fatalf("tamper UPDATE: %v", err)
	}

	tampered, err := st.VerifyAuditChain(ctx, "tenant-a")
	if err != nil {
		t.Fatalf("VerifyAuditChain after tamper: %v", err)
	}
	if tampered.Valid || tampered.BrokenAtSeq != 2 {
		t.Fatalf("expected tamper detected at seq=2, got %+v", tampered)
	}

	// Test deletion gap detection on an independent tenant-b.
	for i := 0; i < 3; i++ {
		if _, err := st.AppendAuditLog(ctx, model.AuditLog{
			TenantID:  "tenant-b",
			ActorType: "system",
			Action:    "test.event",
			Status:    "ok",
		}); err != nil {
			t.Fatalf("AppendAuditLog tenant-b[%d]: %v", i, err)
		}
	}
	if _, err := rawDB.Exec(`DELETE FROM audit_logs WHERE tenant_id = 'tenant-b' AND seq = 1`); err != nil {
		t.Fatalf("delete seq=1: %v", err)
	}
	gapRes, err := st.VerifyAuditChain(ctx, "tenant-b")
	if err != nil {
		t.Fatalf("VerifyAuditChain tenant-b: %v", err)
	}
	if gapRes.Valid || gapRes.BrokenAtSeq != 1 {
		t.Fatalf("expected genesis gap detected at seq=1, got %+v", gapRes)
	}
}

func TestLegacyUsersMigrationCompositeUniqueAndAdminToOwnerUpgrade(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy-meta.db")

	// Seed a pre-v2.0.0 SQLite DB with global email UNIQUE, role='admin', and an active session.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	now := time.Now().UTC().UnixNano()
	legacyDDL := `
CREATE TABLE tenants (
	id          TEXT PRIMARY KEY,
	slug        TEXT NOT NULL UNIQUE,
	name        TEXT NOT NULL,
	quota_bytes INTEGER NOT NULL,
	is_demo     INTEGER NOT NULL DEFAULT 0,
	created_at  INTEGER NOT NULL
);
CREATE TABLE users (
	id            TEXT PRIMARY KEY,
	tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	email         TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role          TEXT NOT NULL,
	created_at    INTEGER NOT NULL
);
CREATE TABLE sessions (
	token_hash TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL
);
`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		t.Fatalf("exec legacy DDL: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO tenants VALUES ('t1', 'org-one', 'Org One', 100000, 0, ?), ('t2', 'org-two', 'Org Two', 100000, 0, ?)`, now, now); err != nil {
		t.Fatalf("insert tenants: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO users VALUES ('u1', 't1', 'ops@acme.io', 'hash1', 'admin', ?)`, now); err != nil {
		t.Fatalf("insert legacy admin: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO sessions VALUES ('tokhash1', 'u1', 't1', ?, ?)`, now+int64(time.Hour), now); err != nil {
		t.Fatalf("insert legacy session: %v", err)
	}
	_ = rawDB.Close()

	// Open with v2 meta.Open -> must upgrade legacy admin -> owner, preserve session, and allow same email in t2!
	st, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open on legacy DB: %v", err)
	}

	u1, err := st.GetUser(ctx, "u1")
	if err != nil {
		t.Fatalf("GetUser u1: %v", err)
	}
	if u1.Role != model.RoleOwner {
		t.Fatalf("expected legacy admin upgraded to owner, got %q", u1.Role)
	}

	if _, _, _, err := st.GetSessionWithUserAndTenant(ctx, "tokhash1"); err != nil {
		t.Fatalf("expected existing session to survive users table rebuild: %v", err)
	}

	// Same email in a second tenant must now succeed under UNIQUE(tenant_id, email)!
	if err := st.CreateUser(ctx, model.User{
		ID:           "u2",
		TenantID:     "t2",
		Email:        "ops@acme.io",
		PasswordHash: "hash2",
		Role:         model.RoleAdmin,
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("expected same email in tenant t2 to succeed: %v", err)
	}
	_ = st.Close()

	// Reopening must NOT promote newly created v2 'admin' user u2 to 'owner'!
	st2, err := meta.Open(dbPath)
	if err != nil {
		t.Fatalf("meta.Open 2: %v", err)
	}
	defer st2.Close()

	u2, err := st2.GetUser(ctx, "u2")
	if err != nil {
		t.Fatalf("GetUser u2 after reopen: %v", err)
	}
	if u2.Role != model.RoleAdmin {
		t.Fatalf("v2 admin user must remain admin across restarts, got %q", u2.Role)
	}
}
