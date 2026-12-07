package meta

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
)

// UpsertAttackStory inserts or updates an AttackStory record for a tenant.
func (s *Store) UpsertAttackStory(ctx context.Context, st model.AttackStory) error {
	st.TenantID = strings.TrimSpace(st.TenantID)
	if st.TenantID == "" {
		return errors.New("meta: tenant_id is required")
	}
	if st.ID == "" {
		st.ID = uuid.NewString()
	}
	nowNS := time.Now().UTC().UnixNano()
	if st.FirstSeenTS <= 0 {
		st.FirstSeenTS = nowNS
	}
	if st.LastSeenTS <= 0 {
		st.LastSeenTS = st.FirstSeenTS
	}
	if st.Status == "" {
		st.Status = model.StoryStatusOpen
	}

	_, err := s.execWrite(ctx, `
		INSERT INTO attack_stories (
			id, tenant_id, cluster_key, title, severity, status, suppressed_until,
			primary_actor, affected_services, affected_assets,
			mitre_tactics, mitre_techniques, signal_ids, trace_ids, finding_ids,
			timeline_json, signal_count, first_seen_ts, last_seen_ts, case_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (tenant_id, id) DO UPDATE SET
			cluster_key = excluded.cluster_key,
			title = excluded.title,
			severity = excluded.severity,
			status = excluded.status,
			suppressed_until = excluded.suppressed_until,
			primary_actor = excluded.primary_actor,
			affected_services = excluded.affected_services,
			affected_assets = excluded.affected_assets,
			mitre_tactics = excluded.mitre_tactics,
			mitre_techniques = excluded.mitre_techniques,
			signal_ids = excluded.signal_ids,
			trace_ids = excluded.trace_ids,
			finding_ids = excluded.finding_ids,
			timeline_json = excluded.timeline_json,
			signal_count = excluded.signal_count,
			first_seen_ts = excluded.first_seen_ts,
			last_seen_ts = excluded.last_seen_ts,
			case_id = excluded.case_id
	`,
		st.ID, st.TenantID, st.ClusterKey, st.Title, st.Severity, st.Status, st.SuppressedUntil,
		st.PrimaryActor,
		marshalJSONOrDefault(nonNilSlice(st.AffectedServices), "[]"),
		marshalJSONOrDefault(nonNilSlice(st.AffectedAssets), "[]"),
		marshalJSONOrDefault(nonNilSlice(st.MITRETactics), "[]"),
		marshalJSONOrDefault(nonNilSlice(st.MITRETechniques), "[]"),
		marshalJSONOrDefault(nonNilSlice(st.SignalIDs), "[]"),
		marshalJSONOrDefault(nonNilSlice(st.TraceIDs), "[]"),
		marshalJSONOrDefault(nonNilSlice(st.FindingIDs), "[]"),
		marshalJSONOrDefault(nonNilEvents(st.Timeline), "[]"),
		st.SignalCount, st.FirstSeenTS, st.LastSeenTS, st.CaseID,
	)
	return err
}

// GetAttackStory retrieves a single AttackStory by (tenantID, id).
func (s *Store) GetAttackStory(ctx context.Context, tenantID, id string) (*model.AttackStory, error) {
	row := s.queryRowRead(ctx, `
		SELECT id, tenant_id, cluster_key, title, severity, status, suppressed_until,
		       primary_actor, affected_services, affected_assets,
		       mitre_tactics, mitre_techniques, signal_ids, trace_ids, finding_ids,
		       timeline_json, signal_count, first_seen_ts, last_seen_ts, case_id
		FROM attack_stories
		WHERE tenant_id = ? AND id = ?
	`, strings.TrimSpace(tenantID), strings.TrimSpace(id))
	return scanAttackStoryRow(row)
}

// ListAttackStories queries AttackStories matching filter ordered by severity descending, then newest first.
func (s *Store) ListAttackStories(ctx context.Context, tenantID string, filter model.StoryFilter) ([]model.AttackStory, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 5000 {
		limit = 5000
	}

	clauses := []string{"tenant_id = ?"}
	args := []any{tenantID}
	if st := strings.ToLower(strings.TrimSpace(filter.Status)); st != "" && st != "all" {
		if st == "active" {
			clauses = append(clauses, "status IN ('open', 'investigating')")
		} else {
			clauses = append(clauses, "status = ?")
			args = append(args, st)
		}
	}
	if sev := strings.ToLower(strings.TrimSpace(filter.Severity)); sev != "" && sev != "all" {
		clauses = append(clauses, "severity = ?")
		args = append(args, sev)
	}
	if actor := strings.TrimSpace(filter.Actor); actor != "" {
		clauses = append(clauses, "LOWER(primary_actor) LIKE ?")
		args = append(args, "%"+strings.ToLower(actor)+"%")
	}
	if filter.MinTS > 0 {
		clauses = append(clauses, "last_seen_ts >= ?")
		args = append(args, filter.MinTS)
	}
	if filter.MaxTS > 0 {
		clauses = append(clauses, "first_seen_ts <= ?")
		args = append(args, filter.MaxTS)
	}

	fetchLimit := limit
	svcFilter := strings.ToLower(strings.TrimSpace(filter.Service))
	if svcFilter != "" && svcFilter != "all" {
		fetchLimit = limit * 4
		if fetchLimit < 200 {
			fetchLimit = 200
		}
	}
	args = append(args, fetchLimit)

	q := `
		SELECT id, tenant_id, cluster_key, title, severity, status, suppressed_until,
		       primary_actor, affected_services, affected_assets,
		       mitre_tactics, mitre_techniques, signal_ids, trace_ids, finding_ids,
		       timeline_json, signal_count, first_seen_ts, last_seen_ts, case_id
		FROM attack_stories
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY
			CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
			last_seen_ts DESC
		LIMIT ?
	`
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	all, err := scanAttackStoryRows(rows)
	if err != nil {
		return nil, err
	}
	if svcFilter == "" || svcFilter == "all" {
		return all, nil
	}

	filtered := make([]model.AttackStory, 0, len(all))
	for _, st := range all {
		matched := false
		for _, svc := range st.AffectedServices {
			if strings.EqualFold(svc, svcFilter) {
				matched = true
				break
			}
		}
		if matched {
			filtered = append(filtered, st)
			if len(filtered) >= limit {
				break
			}
		}
	}
	return filtered, nil
}

// ListActiveStoriesWindow returns open/investigating stories for tenantID updated at or after sinceNS.
func (s *Store) ListActiveStoriesWindow(ctx context.Context, tenantID string, sinceNS int64) ([]model.AttackStory, error) {
	rows, err := s.queryRead(ctx, `
		SELECT id, tenant_id, cluster_key, title, severity, status, suppressed_until,
		       primary_actor, affected_services, affected_assets,
		       mitre_tactics, mitre_techniques, signal_ids, trace_ids, finding_ids,
		       timeline_json, signal_count, first_seen_ts, last_seen_ts, case_id
		FROM attack_stories
		WHERE tenant_id = ? AND status IN ('open', 'investigating') AND last_seen_ts >= ?
		ORDER BY last_seen_ts DESC
		LIMIT 256
	`, strings.TrimSpace(tenantID), sinceNS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAttackStoryRows(rows)
}

// UpdateAttackStoryStatus transitions an AttackStory status and updates suppressed_until.
func (s *Store) UpdateAttackStoryStatus(ctx context.Context, tenantID, id, status string, suppressedUntil int64) error {
	if !model.ValidStoryStatus(status) {
		return errors.New("meta: invalid attack story status")
	}
	res, err := s.execWrite(ctx, `
		UPDATE attack_stories
		SET status = ?, suppressed_until = ?
		WHERE tenant_id = ? AND id = ?
	`, status, suppressedUntil, strings.TrimSpace(tenantID), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetAttackStoryCaseID records the promoted Case ID on an AttackStory.
func (s *Store) SetAttackStoryCaseID(ctx context.Context, tenantID, id, caseID string) error {
	res, err := s.execWrite(ctx, `
		UPDATE attack_stories
		SET case_id = ?
		WHERE tenant_id = ? AND id = ? AND (case_id = '' OR case_id IS NULL)
	`, strings.TrimSpace(caseID), strings.TrimSpace(tenantID), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// PromoteAttackStoryToCase atomically promotes storyID to a Case inside a single SQLite write transaction.
// If the story is already linked to a Case, that existing Case is returned with created=false.
func (s *Store) PromoteAttackStoryToCase(
	ctx context.Context,
	tenantID, storyID string,
	newCase model.Case,
	comment model.CaseComment,
	signalIDs []string,
) (*model.Case, bool, error) {
	tenantID = strings.TrimSpace(tenantID)
	storyID = strings.TrimSpace(storyID)
	if tenantID == "" || storyID == "" {
		return nil, false, ErrNotFound
	}

	sigsJSON, err := marshalSlice(newCase.SignalIDs)
	if err != nil {
		return nil, false, err
	}
	seqsJSON, err := marshalSlice(newCase.LogSeqs)
	if err != nil {
		return nil, false, err
	}
	tracesJSON, err := marshalSlice(newCase.TraceIDs)
	if err != nil {
		return nil, false, err
	}
	iocsJSON, err := marshalSlice(newCase.IOCTags)
	if err != nil {
		return nil, false, err
	}

	var existingCaseID string
	created := false
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx,
			`SELECT case_id FROM attack_stories WHERE tenant_id = ? AND id = ?`,
			tenantID, storyID,
		).Scan(&existingCaseID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if existingCaseID != "" {
			return nil
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO cases (id, tenant_id, title, description, severity, status, assignee, signal_ids, log_seqs, trace_ids, ioc_tags, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newCase.ID, newCase.TenantID, newCase.Title, newCase.Description, newCase.Severity, newCase.Status,
			newCase.Assignee, sigsJSON, seqsJSON, tracesJSON, iocsJSON, newCase.CreatedAt, newCase.UpdatedAt,
		); err != nil {
			return err
		}
		for _, sid := range signalIDs {
			if sid == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE signals SET status = ? WHERE tenant_id = ? AND id = ?`,
				model.SignalStatusEscalated, tenantID, sid,
			); err != nil {
				return err
			}
		}
		if comment.ID != "" {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO case_comments (id, case_id, tenant_id, author, body, kind, created_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?)`,
				comment.ID, comment.CaseID, comment.TenantID, comment.Author, comment.Body, comment.Kind, comment.CreatedAt,
			); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE attack_stories SET case_id = ? WHERE tenant_id = ? AND id = ? AND (case_id = '' OR case_id IS NULL)`,
			newCase.ID, tenantID, storyID,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("meta: story promotion race conflict")
		}
		created = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if !created && existingCaseID != "" {
		existing, cErr := s.GetCase(ctx, tenantID, existingCaseID)
		if cErr == nil && existing != nil {
			return existing, false, nil
		}
		return nil, false, cErr
	}
	return &newCase, true, nil
}

// IsStoryClusterSuppressed reports whether clusterKey has an active false-positive suppression window.
func (s *Store) IsStoryClusterSuppressed(ctx context.Context, tenantID, clusterKey string, nowNS int64) (bool, error) {
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(clusterKey) == "" {
		return false, nil
	}
	var count int
	err := s.queryRowRead(ctx, `
		SELECT COUNT(1)
		FROM attack_stories
		WHERE tenant_id = ? AND cluster_key = ? AND suppressed_until > ?
	`, strings.TrimSpace(tenantID), strings.TrimSpace(clusterKey), nowNS).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func scanAttackStoryRow(row *sql.Row) (*model.AttackStory, error) {
	var (
		st                                                          model.AttackStory
		svcsJSON, assetsJSON, tacsJSON, techsJSON, sigsJSON         string
		tracesJSON, findsJSON, tlJSON                               string
	)
	err := row.Scan(
		&st.ID, &st.TenantID, &st.ClusterKey, &st.Title, &st.Severity, &st.Status, &st.SuppressedUntil,
		&st.PrimaryActor, &svcsJSON, &assetsJSON,
		&tacsJSON, &techsJSON, &sigsJSON, &tracesJSON, &findsJSON,
		&tlJSON, &st.SignalCount, &st.FirstSeenTS, &st.LastSeenTS, &st.CaseID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	hydrateStoryJSON(&st, svcsJSON, assetsJSON, tacsJSON, techsJSON, sigsJSON, tracesJSON, findsJSON, tlJSON)
	return &st, nil
}

func scanAttackStoryRows(rows *sql.Rows) ([]model.AttackStory, error) {
	var out []model.AttackStory
	for rows.Next() {
		var (
			st                                                  model.AttackStory
			svcsJSON, assetsJSON, tacsJSON, techsJSON, sigsJSON string
			tracesJSON, findsJSON, tlJSON                       string
		)
		if err := rows.Scan(
			&st.ID, &st.TenantID, &st.ClusterKey, &st.Title, &st.Severity, &st.Status, &st.SuppressedUntil,
			&st.PrimaryActor, &svcsJSON, &assetsJSON,
			&tacsJSON, &techsJSON, &sigsJSON, &tracesJSON, &findsJSON,
			&tlJSON, &st.SignalCount, &st.FirstSeenTS, &st.LastSeenTS, &st.CaseID,
		); err != nil {
			return nil, err
		}
		hydrateStoryJSON(&st, svcsJSON, assetsJSON, tacsJSON, techsJSON, sigsJSON, tracesJSON, findsJSON, tlJSON)
		out = append(out, st)
	}
	return out, rows.Err()
}

func hydrateStoryJSON(st *model.AttackStory, svcsJSON, assetsJSON, tacsJSON, techsJSON, sigsJSON, tracesJSON, findsJSON, tlJSON string) {
	_ = json.Unmarshal([]byte(svcsJSON), &st.AffectedServices)
	_ = json.Unmarshal([]byte(assetsJSON), &st.AffectedAssets)
	_ = json.Unmarshal([]byte(tacsJSON), &st.MITRETactics)
	_ = json.Unmarshal([]byte(techsJSON), &st.MITRETechniques)
	_ = json.Unmarshal([]byte(sigsJSON), &st.SignalIDs)
	_ = json.Unmarshal([]byte(tracesJSON), &st.TraceIDs)
	_ = json.Unmarshal([]byte(findsJSON), &st.FindingIDs)
	_ = json.Unmarshal([]byte(tlJSON), &st.Timeline)
	if st.AffectedServices == nil {
		st.AffectedServices = []string{}
	}
	if st.AffectedAssets == nil {
		st.AffectedAssets = []string{}
	}
	if st.MITRETactics == nil {
		st.MITRETactics = []string{}
	}
	if st.MITRETechniques == nil {
		st.MITRETechniques = []string{}
	}
	if st.SignalIDs == nil {
		st.SignalIDs = []string{}
	}
	if st.TraceIDs == nil {
		st.TraceIDs = []string{}
	}
	if st.FindingIDs == nil {
		st.FindingIDs = []string{}
	}
	if st.Timeline == nil {
		st.Timeline = []model.StoryEvent{}
	}
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilEvents(in []model.StoryEvent) []model.StoryEvent {
	if in == nil {
		return []model.StoryEvent{}
	}
	return in
}
