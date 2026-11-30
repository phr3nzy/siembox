package meta

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/crypto"
	"github.com/phr3nzy/siembox/internal/model"
)

// CreateAlertWebhook persists a new tenant alert webhook destination, encrypting URL and secret via Vault.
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

	urlEnc, err := s.encryptField(w.URL)
	if err != nil {
		return nil, err
	}
	secretEnc, err := s.encryptField(w.Secret)
	if err != nil {
		return nil, err
	}

	eventsJSON := marshalJSONOrDefault(w.Events, "[]")
	_, err = s.execWrite(ctx, `
		INSERT INTO alert_webhooks (
			id, tenant_id, name, provider, url, secret_enc, min_severity, events,
			enabled, last_status_code, last_error, last_sent_ts, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', 0, ?)
	`, w.ID, w.TenantID, w.Name, w.Provider, urlEnc, secretEnc, w.MinSeverity, eventsJSON, boolToInt(w.Enabled), w.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &w, nil
}

// UpdateAlertWebhook updates an existing tenant webhook and encrypts URL/secret at rest (upgrading legacy plaintext rows).
func (s *Store) UpdateAlertWebhook(ctx context.Context, w model.AlertWebhook) (*model.AlertWebhook, error) {
	w.TenantID = strings.TrimSpace(w.TenantID)
	w.ID = strings.TrimSpace(w.ID)
	if w.TenantID == "" || w.ID == "" {
		return nil, errors.New("meta: tenant_id and webhook id are required")
	}
	existing, err := s.GetAlertWebhook(ctx, w.TenantID, w.ID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(w.Name) != "" {
		existing.Name = strings.TrimSpace(w.Name)
	}
	if strings.TrimSpace(w.Provider) != "" {
		prov := strings.ToLower(strings.TrimSpace(w.Provider))
		if !model.ValidWebhookProvider(prov) {
			return nil, errors.New("meta: invalid webhook provider")
		}
		existing.Provider = prov
	}
	if strings.TrimSpace(w.URL) != "" {
		existing.URL = strings.TrimSpace(w.URL)
	}
	if w.Secret != "" {
		existing.Secret = w.Secret
	}
	if strings.TrimSpace(w.MinSeverity) != "" {
		existing.MinSeverity = strings.ToLower(strings.TrimSpace(w.MinSeverity))
	}
	if len(w.Events) > 0 {
		existing.Events = w.Events
	}
	existing.Enabled = w.Enabled
	existing.HasSecret = existing.Secret != ""

	urlEnc, err := s.encryptField(existing.URL)
	if err != nil {
		return nil, err
	}
	secretEnc, err := s.encryptField(existing.Secret)
	if err != nil {
		return nil, err
	}
	eventsJSON := marshalJSONOrDefault(existing.Events, "[]")
	res, err := s.execWrite(ctx, `
		UPDATE alert_webhooks
		SET name = ?, provider = ?, url = ?, secret_enc = ?, min_severity = ?, events = ?, enabled = ?
		WHERE tenant_id = ? AND id = ?
	`, existing.Name, existing.Provider, urlEnc, secretEnc, existing.MinSeverity, eventsJSON, boolToInt(existing.Enabled), existing.TenantID, existing.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return existing, nil
}

// GetAlertWebhook returns a single decrypted AlertWebhook for (tenantID, id), transparently supporting legacy plaintext rows.
func (s *Store) GetAlertWebhook(ctx context.Context, tenantID, id string) (*model.AlertWebhook, error) {
	row := s.queryRowRead(ctx, `
		SELECT id, tenant_id, name, provider, url, secret_enc, min_severity, events,
		       enabled, last_status_code, last_error, last_sent_ts, created_at
		FROM alert_webhooks
		WHERE tenant_id = ? AND id = ?
	`, strings.TrimSpace(tenantID), strings.TrimSpace(id))
	return s.scanAlertWebhookRow(row)
}

// ListAlertWebhooks lists all persisted AlertWebhooks for tenantID ordered newest-first with decrypted fields.
func (s *Store) ListAlertWebhooks(ctx context.Context, tenantID string) ([]model.AlertWebhook, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, errors.New("meta: tenant_id is required")
	}
	rows, err := s.queryRead(ctx, `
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
			rawURL     string
			rawSecret  string
		)
		if err := rows.Scan(
			&w.ID, &w.TenantID, &w.Name, &w.Provider, &rawURL, &rawSecret,
			&w.MinSeverity, &eventsJSON, &enabledInt,
			&w.LastStatusCode, &w.LastError, &w.LastSentTS, &w.CreatedAt,
		); err != nil {
			return nil, err
		}
		urlPlain, err := s.decryptField(rawURL)
		if err != nil {
			return nil, err
		}
		secPlain, err := s.decryptField(rawSecret)
		if err != nil {
			return nil, err
		}
		w.URL = urlPlain
		w.Secret = secPlain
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

// RecordWebhookDelivery records the outcome of the latest delivery attempt on an alert webhook,
// transparently upgrading any pre-v2.0.0 plaintext url/secret_enc columns to enc:v1:... on write.
func (s *Store) RecordWebhookDelivery(ctx context.Context, tenantID, id string, statusCode int, errMsg string, sentTS int64) error {
	if sentTS <= 0 {
		sentTS = time.Now().UTC().UnixNano()
	}
	if len(errMsg) > 512 {
		errMsg = errMsg[:512]
	}
	tid := strings.TrimSpace(tenantID)
	wid := strings.TrimSpace(id)

	if s.Vault() == nil {
		_, err := s.execWrite(ctx, `
			UPDATE alert_webhooks
			SET last_status_code = ?, last_error = ?, last_sent_ts = ?
			WHERE tenant_id = ? AND id = ?
		`, statusCode, errMsg, sentTS, tid, wid)
		return err
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var rawURL, rawSecret string
		if err := tx.QueryRowContext(ctx, `SELECT url, secret_enc FROM alert_webhooks WHERE tenant_id = ? AND id = ?`, tid, wid).Scan(&rawURL, &rawSecret); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		needUpgrade := (rawURL != "" && !crypto.IsEncrypted(rawURL)) || (rawSecret != "" && !crypto.IsEncrypted(rawSecret))
		if !needUpgrade {
			_, err := tx.ExecContext(ctx, `
				UPDATE alert_webhooks
				SET last_status_code = ?, last_error = ?, last_sent_ts = ?
				WHERE tenant_id = ? AND id = ?
			`, statusCode, errMsg, sentTS, tid, wid)
			return err
		}
		urlEnc, err := s.encryptField(rawURL)
		if err != nil {
			return err
		}
		secretEnc, err := s.encryptField(rawSecret)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE alert_webhooks
			SET url = ?, secret_enc = ?, last_status_code = ?, last_error = ?, last_sent_ts = ?
			WHERE tenant_id = ? AND id = ?
		`, urlEnc, secretEnc, statusCode, errMsg, sentTS, tid, wid)
		return err
	})
}

func (s *Store) scanAlertWebhookRow(row *sql.Row) (*model.AlertWebhook, error) {
	var (
		w          model.AlertWebhook
		eventsJSON string
		enabledInt int
		rawURL     string
		rawSecret  string
	)
	err := row.Scan(
		&w.ID, &w.TenantID, &w.Name, &w.Provider, &rawURL, &rawSecret,
		&w.MinSeverity, &eventsJSON, &enabledInt,
		&w.LastStatusCode, &w.LastError, &w.LastSentTS, &w.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	urlPlain, err := s.decryptField(rawURL)
	if err != nil {
		return nil, err
	}
	secPlain, err := s.decryptField(rawSecret)
	if err != nil {
		return nil, err
	}
	w.URL = urlPlain
	w.Secret = secPlain
	w.Enabled = enabledInt != 0
	w.HasSecret = w.Secret != ""
	_ = json.Unmarshal([]byte(eventsJSON), &w.Events)
	if w.Events == nil {
		w.Events = []string{}
	}
	return &w, nil
}
