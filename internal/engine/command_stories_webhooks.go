package engine

import (
	"context"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

type webhookDispatchJob struct {
	tenantID  string
	eventType string
	severity  string
	payload   any
}

func (c *Coordinator) enqueueWebhookEvent(tenantID, eventType, severity string, payload any) {
	if c == nil || c.webhookCh == nil || tenantID == "" {
		return
	}
	select {
	case c.webhookCh <- webhookDispatchJob{
		tenantID:  tenantID,
		eventType: eventType,
		severity:  strings.ToLower(strings.TrimSpace(severity)),
		payload:   payload,
	}:
	default:
		c.webhookDrops.Add(1)
	}
}

func (c *Coordinator) webhookWorkerLoop(ctx context.Context) {
	defer c.bgWG.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-c.webhookCh:
			c.dispatchWebhookJob(ctx, job)
		}
	}
}

func (c *Coordinator) dispatchWebhookJob(ctx context.Context, job webhookDispatchJob) {
	if c.meta == nil || c.webhooks == nil {
		return
	}
	hooks, err := c.meta.ListAlertWebhooks(ctx, job.tenantID)
	if err != nil || len(hooks) == 0 {
		return
	}
	for _, h := range hooks {
		if !h.Enabled {
			continue
		}
		if !webhookMatchesEvent(h.Events, job.eventType) {
			continue
		}
		if webhookSeverityRank(job.severity) < webhookSeverityRank(h.MinSeverity) {
			continue
		}
		dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		code, dErr := c.webhooks.DispatchEvent(dCtx, h, job.eventType, job.payload)
		cancel()
		errMsg := ""
		if dErr != nil {
			errMsg = dErr.Error()
		}
		_ = c.meta.RecordWebhookDelivery(ctx, job.tenantID, h.ID, code, errMsg, time.Now().UTC().UnixNano())
	}
}

func webhookMatchesEvent(events []string, eventType string) bool {
	if len(events) == 0 {
		return true
	}
	for _, ev := range events {
		if strings.EqualFold(strings.TrimSpace(ev), eventType) || ev == "*" {
			return true
		}
	}
	return false
}

func webhookSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func (c *Coordinator) correlateSignalsAndDispatch(ctx context.Context, tenantID string, sigs []model.SecuritySignal) {
	if c == nil || len(sigs) == 0 {
		return
	}
	for _, sig := range sigs {
		isAnomaly := sig.Attrs != nil && sig.Attrs["signal_origin"] == "behavioral_anomaly"
		if isAnomaly {
			c.enqueueWebhookEvent(tenantID, "behavioral_anomaly", sig.Severity, sig)
		} else {
			c.enqueueWebhookEvent(tenantID, "signal", sig.Severity, sig)
		}

		if c.stories == nil {
			continue
		}
		svc := ""
		if sig.Attrs != nil {
			svc = firstNonEmptyStr(sig.Attrs["service"], sig.Attrs["baseline_scope"])
		}
		if svc == "" && sig.EntityType == "service" {
			svc = sig.EntityID
		}
		var linkedFindings []model.ScanFinding
		if svc != "" && c.meta != nil {
			if fnds, err := c.meta.ListScanFindings(ctx, tenantID, model.FindingFilter{
				Status:  model.FindingStatusOpen,
				Service: svc,
				Limit:   5,
			}); err == nil {
				linkedFindings = fnds
			}
		}
		story, escalated, err := c.stories.IngestSignal(ctx, sig, linkedFindings, nil, nil)
		if err == nil && story != nil && escalated {
			c.enqueueWebhookEvent(tenantID, "attack_story", story.Severity, *story)
		}
	}
}

// EnsureDemoCommandBootstrap idempotently seeds v1.6.0 demo asset_mappings and pre-warmed baselines.
// Returns alreadySeededV160=true when the workspace has already been upgraded to v1.6.0 demo state.
func (c *Coordinator) EnsureDemoCommandBootstrap(
	ctx context.Context,
	tenantID string,
	mappings []model.AssetMapping,
	baselines []model.TenantBaseline,
) (bool, error) {
	if c == nil || c.meta == nil {
		return false, nil
	}
	existingMaps, _ := c.meta.ListAssetMappings(ctx, tenantID)
	hasMarkerMap := false
	for _, m := range existingMaps {
		if m.Pattern == "arn:aws:rds:eu-west-1:123456789012:db:twig-prod" {
			hasMarkerMap = true
			break
		}
	}
	prowlerRuns, _ := c.meta.ListScanRuns(ctx, tenantID, "", "prowler", 1)
	if hasMarkerMap && len(prowlerRuns) > 0 {
		return true, nil
	}

	for _, m := range mappings {
		if _, err := c.meta.UpsertAssetMapping(ctx, m); err != nil {
			return false, err
		}
	}
	for _, b := range baselines {
		if _, err := c.meta.UpsertBaseline(ctx, b); err != nil {
			return false, err
		}
	}
	return false, nil
}
