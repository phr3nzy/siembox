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

// CreateAlertWebhook persists a new tenant alert webhook destination.
func (s *Store) CreateAlertWebhook(ctx context.Context, w model.AlertWebhook) (*model.AlertWebhook, error) {
	w.TenantID = strings.TrimSpace(w.TenantID)
	w.Name = strings.TrimSpace(w.Name)
	w.Provider = strings.ToLower(strings.TrimSpace(w.Provider))
	w.URL = strings.TrimSpace(w.URL)
	if w.TenantID == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	if w.Name == "" || w.URL == "" {
		return nil, errors.New("meta: webhook name and url are required")
	}
	if w.Provider == "" {
		w.Provider = model.WebhookProviderGeneric
	}
	if !model.ValidWebhookProvider(w.Provider) {
		return nil, errors.New("meta: invalid webhook provider (expected generic, slack, discord, or pagerduty)")
	}
	if w.ID == "" {
		w.ID = uuid.NewString()
	}
	if w.MinSeverity == "" {
		w.MinSeverity = "high"
	}
	w.MinSeverity = strings.ToLower(strings.TrimSpace(w.MinSeverity))
	if len(w.Events) == 0 {
		w.Events = []string{"attack_story", "behavioral_anomaly", "ci_gate_failed"}
	}
	if w.CreatedAt <= 0 {
		w.CreatedAt = time.Now().UTC().UnixNano()
	}
	w.HasSecret = w.Secret != ""

	eventsJSON := marshalJSONOrDefault(w.Events, "[]")
	_, err := s.execWrite(ctx, `
		INSERT INTO alert_webhooks (
			id, tenant_id, name, provider, url, secret_enc, min_severity, events,
			enabled, last_status_code, last_error, last_sent_ts, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', 0, ?)
	`, w.ID, w.TenantID, w.Name, w.Provider, w.URL, w.Secret, w.MinSeverity, eventsJSON, boolToInt(w.Enabled), w.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &w, nil
}

// GetAlertWebhook returns a single AlertWebhook for (tenantID, id).
func (s *Store) GetAlertWebhook(ctx context.Context, tenantID, id string) (*model.AlertWebhook, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, name, provider, url, secret_enc, min_severity, events,
		       enabled, last_status_code, last_error, last_sent_ts, created_at
		FROM alert_webhooks
		WHERE tenant_id = ? AND id = ?
	`, strings.TrimSpace(tenantID), strings.TrimSpace(id))
	return scanAlertWebhookRow(row)
}

// ListAlertWebhooks lists all persisted AlertWebhooks for tenantID ordered newest-first.
func (s *Store) ListAlertWebhooks(ctx context.Context, tenantID string) ([]model.AlertWebhook, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, tenant_id, name, provider, url, secret_enc, min_severity, events,
		       enabled, last_status_code, last_error, last_sent_ts, created_at
		FROM alert_webhooks
		WHERE tenant_id = ?
		ORDER BY created_at DESC, id ASC
	`, strings.TrimSpace(tenantID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.AlertWebhook
	for rows.Next() {
		var (
			w          model.AlertWebhook
			eventsJSON string
			enabledInt int
		)
		if err := rows.Scan(
			&w.ID, &w.TenantID, &w.Name, &w.Provider, &w.URL, &w.Secret,
			&w.MinSeverity, &eventsJSON, &enabledInt,
			&w.LastStatusCode, &w.LastError, &w.LastSentTS, &w.CreatedAt,
		); err != nil {
			return nil, err
		}
		w.Enabled = enabledInt != 0
		w.HasSecret = w.Secret != ""
		_ = json.Unmarshal([]byte(eventsJSON), &w.Events)
		if w.Events == nil {
			w.Events = []string{}
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// DeleteAlertWebhook deletes a persisted AlertWebhook by (tenantID, id).
func (s *Store) DeleteAlertWebhook(ctx context.Context, tenantID, id string) error {
	res, err := s.execWrite(ctx, `DELETE FROM alert_webhooks WHERE tenant_id = ? AND id = ?`, strings.TrimSpace(tenantID), strings.TrimSpace(id))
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

// RecordWebhookDelivery records the outcome of the latest delivery attempt on an alert webhook.
func (s *Store) RecordWebhookDelivery(ctx context.Context, tenantID, id string, statusCode int, errMsg string, sentTS int64) error {
	if sentTS <= 0 {
		sentTS = time.Now().UTC().UnixNano()
	}
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	_, err := s.execWrite(ctx, `
		UPDATE alert_webhooks
		SET last_status_code = ?, last_error = ?, last_sent_ts = ?
		WHERE tenant_id = ? AND id = ?
	`, statusCode, errMsg, sentTS, strings.TrimSpace(tenantID), strings.TrimSpace(id))
	return err
}

func scanAlertWebhookRow(row *sql.Row) (*model.AlertWebhook, error) {
	var (
		w          model.AlertWebhook
		eventsJSON string
		enabledInt int
	)
	err := row.Scan(
		&w.ID, &w.TenantID, &w.Name, &w.Provider, &w.URL, &w.Secret,
		&w.MinSeverity, &eventsJSON, &enabledInt,
		&w.LastStatusCode, &w.LastError, &w.LastSentTS, &w.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	w.Enabled = enabledInt != 0
	w.HasSecret = w.Secret != ""
	_ = json.Unmarshal([]byte(eventsJSON), &w.Events)
	if w.Events == nil {
		w.Events = []string{}
	}
	return &w, nil
}
