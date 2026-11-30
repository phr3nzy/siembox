package engine

import (
	"context"
	"fmt"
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
		c.enqueueK2Mirror(tenantID, "signals", sig)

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

		var enrichEvents []model.StoryEvent
		srcIP := ""
		if sig.Attrs != nil {
			srcIP = strings.TrimSpace(sig.Attrs["src_ip"])
		}
		if srcIP == "" && sig.EntityType == "ip" {
			srcIP = strings.TrimSpace(sig.EntityID)
		}
		if srcIP != "" && c.anomalies != nil {
			if wafEv, ok := c.anomalies.RecentWAFBlockEvent(tenantID, srcIP, sig.Timestamp); ok {
				if wafEv.Service == "" {
					wafEv.Service = svc
				}
				enrichEvents = append(enrichEvents, wafEv)
			}
		}
		if svc != "" && c.meta != nil {
			if drift, dErr := c.meta.ComputeServiceDrift(ctx, tenantID, svc, sig.Timestamp); dErr == nil &&
				(drift.Status == model.DriftStatusDrifted || drift.Status == model.DriftStatusUnscanned) {
				enrichEvents = append(enrichEvents, model.StoryEvent{
					Timestamp: sig.Timestamp,
					Kind:      "drift",
					Label:     fmt.Sprintf("Container image %s on %s", strings.ToUpper(drift.Status), svc),
					Detail:    drift.Reason,
					Service:   svc,
					Entity:    drift.RunningDigest,
				})
			}
		}

		downstreamDS := c.inferDownstreamDatastores(tenantID, svc, sig.MatchedTraceIDs, sig.Timestamp)

		story, escalated, err := c.stories.IngestSignal(ctx, sig, linkedFindings, enrichEvents, downstreamDS)
		if err == nil && story != nil && escalated {
			c.enqueueWebhookEvent(tenantID, "attack_story", story.Severity, *story)
			c.enqueueK2Mirror(tenantID, "stories", *story)
		}
	}
}

func (c *Coordinator) inferDownstreamDatastores(tenantID, svc string, traceIDs []string, refTS int64) []string {
	if c == nil || (svc == "" && len(traceIDs) == 0) {
		return nil
	}
	if refTS <= 0 {
		refTS = time.Now().UTC().UnixNano()
	}

	seen := make(map[string]bool)
	var out []string
	addDS := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		low := strings.ToLower(name)
		if seen[low] {
			return
		}
		seen[low] = true
		out = append(out, name)
	}

	// Fast O(1)-per-trace lookup in HotRing trace index for matched traces.
	if c.ring != nil && len(traceIDs) > 0 {
		for _, tid := range traceIDs {
			if tid == "" {
				continue
			}
			spans, _ := c.ring.SnapshotTrace(tenantID, tid)
			for _, sp := range spans {
				if len(sp.Attrs) == 0 {
					continue
				}
				if ds := strings.TrimSpace(sp.Attrs["db.name"]); ds != "" {
					addDS(ds)
				} else if ds := strings.TrimSpace(sp.Attrs["db.system"]); ds != "" && !strings.EqualFold(ds, sp.Service) {
					addDS(ds)
				}
			}
		}
	}

	// Query incremental streaming topology & datastore hints for svc over the trailing 15m window.
	if svc != "" && c.topo != nil {
		topo, hints := c.topo.tenantState(tenantID).query(refTS-int64(15*time.Minute), refTS+int64(time.Minute))
		for _, h := range hints {
			if !strings.EqualFold(h.Service, svc) {
				continue
			}
			if h.DBName != "" {
				addDS(h.DBName)
			} else if h.DBSystem != "" && !strings.EqualFold(h.DBSystem, h.Service) {
				addDS(h.DBSystem)
			}
		}
		for _, e := range topo.Edges {
			if !strings.EqualFold(e.Source, svc) {
				continue
			}
			lt := strings.ToLower(e.Target)
			if strings.Contains(lt, "postgres") || strings.Contains(lt, "redis") || strings.HasSuffix(lt, "-db") || strings.HasSuffix(lt, "-cache") || strings.HasPrefix(lt, "rds-") {
				addDS(e.Target)
			}
		}
	}
	return out
}

const demoV200MarkerPattern = "arn:aws:rds:eu-west-1:123456789012:db:orders-prod"
const demoV200MarkerTarget = "orders-db"

// EnsureDemoCommandBootstrap idempotently seeds v2.0.0 demo asset_mappings and pre-warmed baselines.
// When upgrading a pre-v2.0.0 "demo" workspace lacking the v2.0.0 marker, it performs a one-time
// cleanup of legacy demo rows, cold segments, and in-memory buffers before seeding the v2.0.0 stack.
// Returns alreadySeededV200=true when the workspace has already been upgraded to v2.0.0 demo state.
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
		if m.Pattern == demoV200MarkerPattern && m.TargetAssetID == demoV200MarkerTarget {
			hasMarkerMap = true
			break
		}
	}
	prowlerRuns, _ := c.meta.ListScanRuns(ctx, tenantID, "", "prowler", 1)
	if hasMarkerMap && len(prowlerRuns) > 0 {
		return true, nil
	}

	if tenantID == "demo" {
		deletedSegs, err := c.meta.DeleteTenantDemoState(ctx, tenantID)
		if err != nil {
			return false, err
		}
		if c.storage != nil {
			for _, seg := range deletedSegs {
				c.storage.DeleteSegmentBlobs(ctx, seg)
			}
		}
		if c.ring != nil {
			c.ring.PurgeTenant(tenantID)
		}
		if c.topo != nil {
			c.topo.PurgeTenant(tenantID)
		}
		c.BumpCommandEpoch(tenantID)
		c.l0Mu.Lock()
		for k := range c.l0 {
			if k.tenantID == tenantID {
				delete(c.l0, k)
			}
		}
		c.l0Mu.Unlock()
		c.cmdBufMu.Lock()
		for k := range c.pendingAssets {
			if k.tenantID == tenantID {
				delete(c.pendingAssets, k)
			}
		}
		for k := range c.pendingWAF {
			if k.tenantID == tenantID {
				delete(c.pendingWAF, k)
			}
		}
		c.cmdBufMu.Unlock()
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

// EnsureDemoEnterpriseShowcase idempotently seeds read-only demo showcase integrations,
// multi-role team roster, tenant settings, and a valid SHA-256 hash-chained AI-agent audit trail.
func (c *Coordinator) EnsureDemoEnterpriseShowcase(
	ctx context.Context,
	tenantID string,
	integrations []model.Integration,
	users []model.User,
	auditEntries []model.AuditLog,
	settings model.TenantSettings,
) error {
	if c == nil || c.meta == nil || tenantID == "" {
		return nil
	}

	if existingInts, err := c.meta.ListIntegrations(ctx, tenantID); err == nil && len(existingInts) == 0 {
		for _, it := range integrations {
			_, _ = c.meta.CreateIntegration(ctx, it)
		}
	}
	if userCnt, err := c.meta.CountUsers(ctx, tenantID); err == nil && userCnt == 0 {
		for _, u := range users {
			_ = c.meta.CreateUser(ctx, u)
		}
	}
	if auditCnt, err := c.meta.CountAuditLogs(ctx, tenantID); err == nil && auditCnt == 0 {
		for _, entry := range auditEntries {
			_, _ = c.meta.AppendAuditLog(ctx, entry)
		}
	}
	if _, err := c.meta.GetTenantSettings(ctx, tenantID); err != nil {
		settings.TenantID = tenantID
		_, _ = c.meta.UpsertTenantSettings(ctx, settings)
	}
	return nil
}
