package meta

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

// GetBaseline retrieves a single behavioral baseline entry by (tenantID, scopeKey, kind, value).
func (s *Store) GetBaseline(ctx context.Context, tenantID, scopeKey, kind, value string) (*model.TenantBaseline, error) {
	var b model.TenantBaseline
	err := s.queryRowRead(ctx, `
		SELECT tenant_id, scope_key, kind, value, state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
		FROM tenant_baselines
		WHERE tenant_id = ? AND scope_key = ? AND kind = ? AND value = ?
	`, strings.TrimSpace(tenantID), strings.TrimSpace(scopeKey), strings.TrimSpace(kind), strings.TrimSpace(value)).Scan(
		&b.TenantID, &b.ScopeKey, &b.Kind, &b.Value, &b.State,
		&b.FirstSeenTS, &b.LastSeenTS, &b.LastAlertTS, &b.HitCount,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// UpsertBaseline atomically inserts or updates a tenant behavioral baseline row.
// An existing 'trusted' row is never downgraded back to 'anomalous' or 'baseline'.
func (s *Store) UpsertBaseline(ctx context.Context, b model.TenantBaseline) (*model.TenantBaseline, error) {
	b.TenantID = strings.TrimSpace(b.TenantID)
	b.ScopeKey = strings.TrimSpace(b.ScopeKey)
	b.Kind = strings.TrimSpace(b.Kind)
	b.Value = strings.TrimSpace(b.Value)
	if b.TenantID == "" || b.ScopeKey == "" || b.Kind == "" || b.Value == "" {
		return nil, errors.New("meta: baseline tenant_id, scope_key, kind, and value are required")
	}
	nowNS := time.Now().UTC().UnixNano()
	if b.LastSeenTS <= 0 {
		b.LastSeenTS = nowNS
	}
	if b.FirstSeenTS <= 0 {
		b.FirstSeenTS = b.LastSeenTS
	}
	if b.State == "" {
		b.State = model.BaselineStateBaseline
	}
	if b.HitCount <= 0 {
		b.HitCount = 1
	}

	var stored model.TenantBaseline
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var (
			exState     string
			exFirst     int64
			exLast      int64
			exLastAlert int64
			exHits      int64
		)
		rowErr := tx.QueryRowContext(ctx, `
			SELECT state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
			FROM tenant_baselines
			WHERE tenant_id = ? AND scope_key = ? AND kind = ? AND value = ?
		`, b.TenantID, b.ScopeKey, b.Kind, b.Value).Scan(&exState, &exFirst, &exLast, &exLastAlert, &exHits)

		if errors.Is(rowErr, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO tenant_baselines (
					tenant_id, scope_key, kind, value, state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, b.TenantID, b.ScopeKey, b.Kind, b.Value, b.State, b.FirstSeenTS, b.LastSeenTS, b.LastAlertTS, b.HitCount); err != nil {
				return err
			}
			stored = b
			return nil
		}
		if rowErr != nil {
			return rowErr
		}

		nextState := exState
		if exState != model.BaselineStateTrusted {
			if b.State == model.BaselineStateTrusted {
				nextState = model.BaselineStateTrusted
			} else if b.State == model.BaselineStateAnomalous {
				// Allow upgrading 'baseline' -> 'anomalous' (e.g. previously passing image digest now stale/gate-failed).
				nextState = model.BaselineStateAnomalous
			} else if exState == "" {
				nextState = b.State
			}
		}
		nextFirst := exFirst
		if nextFirst == 0 || (b.FirstSeenTS > 0 && b.FirstSeenTS < nextFirst) {
			nextFirst = b.FirstSeenTS
		}
		nextLast := exLast
		if b.LastSeenTS > nextLast {
			nextLast = b.LastSeenTS
		}
		nextAlert := exLastAlert
		if b.LastAlertTS > nextAlert {
			nextAlert = b.LastAlertTS
		}
		nextHits := exHits + b.HitCount

		if _, err := tx.ExecContext(ctx, `
			UPDATE tenant_baselines
			SET state = ?, first_seen_ts = ?, last_seen_ts = ?, last_alert_ts = ?, hit_count = ?
			WHERE tenant_id = ? AND scope_key = ? AND kind = ? AND value = ?
		`, nextState, nextFirst, nextLast, nextAlert, nextHits, b.TenantID, b.ScopeKey, b.Kind, b.Value); err != nil {
			return err
		}
		stored = model.TenantBaseline{
			TenantID:    b.TenantID,
			ScopeKey:    b.ScopeKey,
			Kind:        b.Kind,
			Value:       b.Value,
			State:       nextState,
			FirstSeenTS: nextFirst,
			LastSeenTS:  nextLast,
			LastAlertTS: nextAlert,
			HitCount:    nextHits,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.baselineEpoch.Add(1)
	return &stored, nil
}

// TrustBaseline explicitly marks (tenantID, scopeKey, kind, value) as 'trusted', suppressing future behavioral anomalies.
func (s *Store) TrustBaseline(ctx context.Context, tenantID, scopeKey, kind, value string, nowNS int64) (*model.TenantBaseline, error) {
	tenantID = strings.TrimSpace(tenantID)
	scopeKey = strings.TrimSpace(scopeKey)
	kind = strings.TrimSpace(kind)
	value = strings.TrimSpace(value)
	if tenantID == "" || scopeKey == "" || kind == "" || value == "" {
		return nil, errors.New("meta: tenant_id, scope_key, kind, and value are required")
	}
	if nowNS <= 0 {
		nowNS = time.Now().UTC().UnixNano()
	}

	_, err := s.execWrite(ctx, `
		INSERT INTO tenant_baselines (
			tenant_id, scope_key, kind, value, state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
		) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1)
		ON CONFLICT (tenant_id, scope_key, kind, value) DO UPDATE SET
			state = ?,
			last_seen_ts = CASE WHEN excluded.last_seen_ts > tenant_baselines.last_seen_ts THEN excluded.last_seen_ts ELSE tenant_baselines.last_seen_ts END
	`, tenantID, scopeKey, kind, value, model.BaselineStateTrusted, nowNS, nowNS, model.BaselineStateTrusted)
	if err != nil {
		return nil, err
	}
	s.baselineEpoch.Add(1)
	return s.GetBaseline(ctx, tenantID, scopeKey, kind, value)
}

// UpsertBaselinesBatch flushes multiple baseline updates in a single SQLite write transaction.
func (s *Store) UpsertBaselinesBatch(ctx context.Context, items []model.TenantBaseline) error {
	if len(items) == 0 {
		return nil
	}
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		nowNS := time.Now().UTC().UnixNano()
		for _, b := range items {
			b.TenantID = strings.TrimSpace(b.TenantID)
			b.ScopeKey = strings.TrimSpace(b.ScopeKey)
			b.Kind = strings.TrimSpace(b.Kind)
			b.Value = strings.TrimSpace(b.Value)
			if b.TenantID == "" || b.ScopeKey == "" || b.Kind == "" || b.Value == "" {
				continue
			}
			if b.LastSeenTS <= 0 {
				b.LastSeenTS = nowNS
			}
			if b.FirstSeenTS <= 0 {
				b.FirstSeenTS = b.LastSeenTS
			}
			if b.State == "" {
				b.State = model.BaselineStateBaseline
			}
			if b.HitCount <= 0 {
				b.HitCount = 1
			}

			var (
				exState     string
				exFirst     int64
				exLast      int64
				exLastAlert int64
				exHits      int64
			)
			rowErr := tx.QueryRowContext(ctx, `
				SELECT state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
				FROM tenant_baselines
				WHERE tenant_id = ? AND scope_key = ? AND kind = ? AND value = ?
			`, b.TenantID, b.ScopeKey, b.Kind, b.Value).Scan(&exState, &exFirst, &exLast, &exLastAlert, &exHits)

			if errors.Is(rowErr, sql.ErrNoRows) {
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO tenant_baselines (
						tenant_id, scope_key, kind, value, state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, b.TenantID, b.ScopeKey, b.Kind, b.Value, b.State, b.FirstSeenTS, b.LastSeenTS, b.LastAlertTS, b.HitCount); err != nil {
					return err
				}
				continue
			}
			if rowErr != nil {
				return rowErr
			}

			nextState := exState
			if exState != model.BaselineStateTrusted {
				if b.State == model.BaselineStateTrusted {
					nextState = model.BaselineStateTrusted
				} else if b.State == model.BaselineStateAnomalous {
					nextState = model.BaselineStateAnomalous
				} else if exState == "" {
					nextState = b.State
				}
			}
			nextFirst := exFirst
			if nextFirst == 0 || (b.FirstSeenTS > 0 && b.FirstSeenTS < nextFirst) {
				nextFirst = b.FirstSeenTS
			}
			nextLast := exLast
			if b.LastSeenTS > nextLast {
				nextLast = b.LastSeenTS
			}
			nextAlert := exLastAlert
			if b.LastAlertTS > nextAlert {
				nextAlert = b.LastAlertTS
			}
			nextHits := exHits + b.HitCount

			if _, err := tx.ExecContext(ctx, `
				UPDATE tenant_baselines
				SET state = ?, first_seen_ts = ?, last_seen_ts = ?, last_alert_ts = ?, hit_count = ?
				WHERE tenant_id = ? AND scope_key = ? AND kind = ? AND value = ?
			`, nextState, nextFirst, nextLast, nextAlert, nextHits, b.TenantID, b.ScopeKey, b.Kind, b.Value); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.baselineEpoch.Add(1)
	return nil
}

// ListBaselinesForScope lists persisted baseline rows filtered by optional scopeKey and kind.
func (s *Store) ListBaselinesForScope(ctx context.Context, tenantID, scopeKey, kind string) ([]model.TenantBaseline, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	clauses := []string{"tenant_id = ?"}
	args := []any{strings.TrimSpace(tenantID)}
	if sk := strings.TrimSpace(scopeKey); sk != "" {
		clauses = append(clauses, "scope_key = ?")
		args = append(args, sk)
	}
	if k := strings.TrimSpace(kind); k != "" {
		clauses = append(clauses, "kind = ?")
		args = append(args, k)
	}

	q := `
		SELECT tenant_id, scope_key, kind, value, state, first_seen_ts, last_seen_ts, last_alert_ts, hit_count
		FROM tenant_baselines
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY last_seen_ts DESC, value ASC
	`
	rows, err := s.queryRead(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.TenantBaseline
	for rows.Next() {
		var b model.TenantBaseline
		if err := rows.Scan(
			&b.TenantID, &b.ScopeKey, &b.Kind, &b.Value, &b.State,
			&b.FirstSeenTS, &b.LastSeenTS, &b.LastAlertTS, &b.HitCount,
		); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetBaselineScopeStats returns total observed hits and earliest first_seen_ts for (tenantID, scopeKey, kind).
func (s *Store) GetBaselineScopeStats(ctx context.Context, tenantID, scopeKey, kind string) (totalHits int64, earliestFirstSeen int64, err error) {
	var hits sql.NullInt64
	var first sql.NullInt64
	err = s.queryRowRead(ctx, `
		SELECT COALESCE(SUM(hit_count), 0), COALESCE(MIN(first_seen_ts), 0)
		FROM tenant_baselines
		WHERE tenant_id = ? AND scope_key = ? AND kind = ?
	`, strings.TrimSpace(tenantID), strings.TrimSpace(scopeKey), strings.TrimSpace(kind)).Scan(&hits, &first)
	if err != nil {
		return 0, 0, err
	}
	return hits.Int64, first.Int64, nil
}
