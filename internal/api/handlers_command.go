package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/phr3nzy/siembox/internal/engine"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/traces"
)

// --- Command Center DTOs ---

type commandSitrepSummary struct {
	ActiveStories     int            `json:"active_stories"`
	CriticalStories   int            `json:"critical_stories"`
	HighStories       int            `json:"high_stories"`
	ToxicCount        int            `json:"toxic_count"`
	TopToxicService   string         `json:"top_toxic_service,omitempty"`
	TopToxicScore     int            `json:"top_toxic_score,omitempty"`
	DriftedServices   int            `json:"drifted_services"`
	UnscannedServices int            `json:"unscanned_services"`
	VerifiedServices  int            `json:"verified_services"`
	Anomalies24h      int            `json:"anomalies_24h"`
	Posture           map[string]int `json:"posture"`
}

type commandGraphNode struct {
	ID                string         `json:"id"`
	AssetType         string         `json:"asset_type"`
	AssetID           string         `json:"asset_id"`
	Label             string         `json:"label"`
	Layer             int            `json:"layer"`
	Environment       string         `json:"environment,omitempty"`
	Status            string         `json:"status"`
	DriftStatus       string         `json:"drift_status,omitempty"`
	InternetFacing    bool           `json:"internet_facing"`
	Calls             int64          `json:"calls"`
	Errors            int64          `json:"errors"`
	ErrorRate         float64        `json:"error_rate"`
	P95MS             float64        `json:"p95_ms"`
	P99MS             float64        `json:"p99_ms"`
	PostureCounts     map[string]int `json:"posture_counts,omitempty"`
	ActiveStories     int            `json:"active_stories"`
	AnomalyCount      int            `json:"anomaly_count"`
	ToxicScore        int            `json:"toxic_score"`
	WAFBlocks         int64          `json:"waf_blocks,omitempty"`
	ImageDigest       string         `json:"image_digest,omitempty"`
	RunningContainers int            `json:"running_containers,omitempty"`
}

type commandGraphEdge struct {
	ID           string  `json:"id"`
	Source       string  `json:"source"`
	Target       string  `json:"target"`
	Kind         string  `json:"kind"`
	Label        string  `json:"label,omitempty"`
	Calls        int64   `json:"calls,omitempty"`
	Errors       int64   `json:"errors,omitempty"`
	P95MS        float64 `json:"p95_ms,omitempty"`
	P99MS        float64 `json:"p99_ms,omitempty"`
	BlockedCount int64   `json:"blocked_count,omitempty"`
	Anomalous    bool    `json:"anomalous,omitempty"`
	Badge        string  `json:"badge,omitempty"`
}

type commandGraphResponse struct {
	Range string             `json:"range"`
	Nodes []commandGraphNode `json:"nodes"`
	Edges []commandGraphEdge `json:"edges"`
}

type commandTraceSummary struct {
	TraceID    string  `json:"trace_id"`
	SpanID     string  `json:"span_id"`
	Operation  string  `json:"operation"`
	StatusCode string  `json:"status_code"`
	DurationMS float64 `json:"duration_ms"`
	Timestamp  int64   `json:"timestamp"`
}

type commandAssetDossier struct {
	AssetType          string                       `json:"asset_type"`
	AssetID            string                       `json:"asset_id"`
	ResolvedTarget     string                       `json:"resolved_target,omitempty"`
	Asset              *model.RuntimeAsset          `json:"asset,omitempty"`
	Drift              *model.DriftVerdict          `json:"drift,omitempty"`
	Toxic              *model.ToxicCombination      `json:"toxic,omitempty"`
	RED                map[string]any               `json:"red"`
	WAF                map[string]any               `json:"waf"`
	Containers         []model.RuntimeAsset         `json:"containers"`
	ObservedEgress     []model.ObservedDestination  `json:"observed_egress"`
	ObservedTLSIssuers []model.ObservedTLSIssuer    `json:"observed_tls_issuers"`
	Findings           []model.ScanFinding          `json:"findings"`
	FindingsByCategory map[string][]model.ScanFinding `json:"findings_by_category"`
	Stories            []model.AttackStory          `json:"stories"`
	RecentSignals      []model.SecuritySignal       `json:"recent_signals"`
	RecentTraces       []commandTraceSummary        `json:"recent_traces"`
	Mappings           []model.AssetMapping         `json:"mappings"`
	LinkedRepos        []string                     `json:"linked_repos,omitempty"`
}

// --- Range parsing ---

func parseCommandRange(raw string) (string, time.Duration) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1h":
		return "1h", 1 * time.Hour
	case "7d":
		return "7d", 7 * 24 * time.Hour
	default:
		return "24h", 24 * time.Hour
	}
}

// --- Shared Fleet Computation ---

const (
	fleetCacheTTL     = 5 * time.Second
	fleetCacheMaxSize = 256
)

type fleetCacheKey struct {
	tenantID   string
	rangeLabel string
}

type fleetCacheEntry struct {
	cmdEpoch  uint64
	metaEpoch uint64
	expiresAt int64
	snap      *commandFleetSnapshot
}

type commandFleetSnapshot struct {
	rangeLabel    string
	nowNS         int64
	sinceNS       int64
	assets        []model.RuntimeAsset
	wafStats      []model.WAFHourlyStat
	mappings      []model.AssetMapping
	openFinds     []model.ScanFinding
	findingsBySvc map[string][]model.ScanFinding
	stories       []model.AttackStory
	signals24h    []model.SecuritySignal
	baselines     []model.TenantBaseline
	dbHints       []engine.SpanDatastoreHint
	topo          *traces.ServiceGraph
	driftBySvc    map[string]model.DriftVerdict
	toxicList     []model.ToxicCombination
	toxicBySvc    map[string]model.ToxicCombination
	summary       commandSitrepSummary
}

func (s *Server) buildCommandFleet(ctx context.Context, tenantID, rawRange string) (*commandFleetSnapshot, error) {
	rangeLabel, dur := parseCommandRange(rawRange)
	key := fleetCacheKey{tenantID: tenantID, rangeLabel: rangeLabel}
	cmdEpoch := s.coord.CommandEpoch(tenantID)
	metaEpoch := s.coord.Meta().WriteEpoch()
	nowNS := time.Now().UTC().UnixNano()

	if s.fleetCache != nil {
		s.fleetCacheMu.RLock()
		if ent, ok := s.fleetCache[key]; ok && ent.cmdEpoch == cmdEpoch && ent.metaEpoch == metaEpoch && nowNS < ent.expiresAt {
			s.fleetCacheMu.RUnlock()
			return ent.snap, nil
		}
		s.fleetCacheMu.RUnlock()
	}

	sfKey := tenantID + "\x00" + rangeLabel
	v, err, _ := s.fleetSF.Do(sfKey, func() (any, error) {
		curCmd := s.coord.CommandEpoch(tenantID)
		curMeta := s.coord.Meta().WriteEpoch()
		curNow := time.Now().UTC().UnixNano()
		if s.fleetCache != nil {
			s.fleetCacheMu.RLock()
			if ent, ok := s.fleetCache[key]; ok && ent.cmdEpoch == curCmd && ent.metaEpoch == curMeta && curNow < ent.expiresAt {
				s.fleetCacheMu.RUnlock()
				return ent.snap, nil
			}
			s.fleetCacheMu.RUnlock()
		}

		buildCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		snap, err := s.buildCommandFleetUncached(buildCtx, tenantID, rangeLabel, dur)
		if err != nil {
			return nil, err
		}
		if s.fleetCache != nil {
			s.fleetCacheMu.Lock()
			if len(s.fleetCache) >= fleetCacheMaxSize {
				clear(s.fleetCache)
			}
			s.fleetCache[key] = fleetCacheEntry{
				cmdEpoch:  curCmd,
				metaEpoch: curMeta,
				expiresAt: time.Now().UTC().UnixNano() + int64(fleetCacheTTL),
				snap:      snap,
			}
			s.fleetCacheMu.Unlock()
		}
		return snap, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*commandFleetSnapshot), nil
}

func (s *Server) buildCommandFleetUncached(ctx context.Context, tenantID, rangeLabel string, dur time.Duration) (*commandFleetSnapshot, error) {
	now := time.Now().UTC()
	nowNS := now.UnixNano()
	sinceNS := now.Add(-dur).UnixNano()
	since24h := now.Add(-24 * time.Hour).UnixNano()

	assets, err := s.coord.Meta().ListActiveRuntimeAssets(ctx, tenantID, nowNS)
	if err != nil {
		return nil, err
	}
	wafStats, _ := s.coord.Meta().QueryWAFStatsWindow(ctx, tenantID, sinceNS)
	mappings, _ := s.coord.Meta().ListAssetMappings(ctx, tenantID)
	allActiveFinds, _ := s.coord.Meta().ListScanFindings(ctx, tenantID, model.FindingFilter{Status: "active", Branch: "default", Limit: 3000})

	stories, _ := s.coord.Meta().ListAttackStories(ctx, tenantID, model.StoryFilter{Status: "active", Limit: 100})
	signals24h, _ := s.coord.Meta().ListSignals(ctx, tenantID, model.SignalFilter{MinTS: since24h, Limit: 1000})
	baselines, _ := s.coord.Meta().ListBaselinesForScope(ctx, tenantID, "", "")

	topo, dbHints, _ := s.coord.ServiceTopologyWithHints(ctx, tenantID, sinceNS, nowNS+int64(time.Minute))
	if topo == nil {
		topo = &traces.ServiceGraph{Nodes: []traces.ServiceNode{}, Edges: []traces.ServiceEdge{}}
	}

	snap := &commandFleetSnapshot{
		rangeLabel: rangeLabel,
		nowNS:      nowNS,
		sinceNS:    sinceNS,
		assets:     assets,
		wafStats:   wafStats,
		mappings:   mappings,
		openFinds:  allActiveFinds,
		stories:    stories,
		signals24h: signals24h,
		baselines:  baselines,
		dbHints:    dbHints,
		topo:       topo,
		driftBySvc: make(map[string]model.DriftVerdict),
		toxicBySvc: make(map[string]model.ToxicCombination),
	}

	// Build service & datastore sets and directed adjacency maps.
	datastores := make(map[string]bool)
	serviceAssets := make(map[string]model.RuntimeAsset)
	canonicalName := make(map[string]string)
	for _, a := range assets {
		lowID := strings.ToLower(a.AssetID)
		switch a.AssetType {
		case model.AssetTypeDatastore:
			datastores[lowID] = true
			canonicalName[lowID] = a.AssetID
		case model.AssetTypeService:
			serviceAssets[lowID] = a
			canonicalName[lowID] = a.AssetID
		}
	}
	// Also treat topology nodes that match datastore names (rds-*, *-db, *redis*, *postgres*) as datastores if flagged.
	for _, n := range topo.Nodes {
		ln := strings.ToLower(n.Service)
		if datastores[ln] {
			continue
		}
		if strings.Contains(ln, "postgres") || strings.Contains(ln, "redis") || strings.HasSuffix(ln, "-db") || strings.HasSuffix(ln, "-cache") || strings.HasPrefix(ln, "rds-") {
			datastores[ln] = true
			if canonicalName[ln] == "" {
				canonicalName[ln] = n.Service
			}
			continue
		}
		if _, ok := serviceAssets[ln]; !ok {
			serviceAssets[ln] = model.RuntimeAsset{
				TenantID:   tenantID,
				AssetType:  model.AssetTypeService,
				AssetID:    n.Service,
				Service:    n.Service,
				LastSeenTS: nowNS,
			}
			canonicalName[ln] = n.Service
		}
	}

	// Build adjacency for 2-hop BFS (forward: caller -> callee; reverse: callee -> caller).
	fwdAdj := make(map[string][]string)
	revAdj := make(map[string][]string)
	addEdge := func(src, dst string) {
		sLow, dLow := strings.ToLower(strings.TrimSpace(src)), strings.ToLower(strings.TrimSpace(dst))
		if sLow == "" || dLow == "" || sLow == dLow {
			return
		}
		fwdAdj[sLow] = appendUniqueStrSlice(fwdAdj[sLow], dLow)
		revAdj[dLow] = appendUniqueStrSlice(revAdj[dLow], sLow)
	}
	for _, e := range topo.Edges {
		addEdge(e.Source, e.Target)
	}
	// Also infer service -> datastore edges from explicit db_host mappings and streaming span datastore hints.
	for _, h := range dbHints {
		if h.Service == "" {
			continue
		}
		ds := resolveDatastoreHintName(h, mappings)
		if ds != "" && !strings.EqualFold(ds, h.Service) {
			lowDS := strings.ToLower(ds)
			datastores[lowDS] = true
			if canonicalName[lowDS] == "" {
				canonicalName[lowDS] = ds
			}
			addEdge(h.Service, ds)
		}
	}

	// Track WAF-protected services and windowed WAF block/allow totals.
	wafProtected := make(map[string]bool)
	var totalWAFBlocks, totalWAFAllows int64
	for _, ws := range wafStats {
		totalWAFBlocks += ws.BlockedCount
		totalWAFAllows += ws.AllowedCount
		if ws.Service != "" {
			wafProtected[strings.ToLower(ws.Service)] = true
		}
	}

	// Map findings to services AND datastores (via explicit service, dast_host mapping, observed_hosts, and cloud_arn_prefix mapping).
	hostToService := make(map[string]string)
	for _, a := range serviceAssets {
		for _, h := range a.ObservedHosts {
			hostToService[strings.ToLower(h)] = strings.ToLower(a.AssetID)
		}
	}
	for _, m := range mappings {
		if m.TargetAssetType == model.AssetTypeService && (m.MatchKind == model.MappingKindDASTHost || m.MatchKind == model.MappingKindWAFHost) {
			hostToService[strings.ToLower(m.Pattern)] = strings.ToLower(m.TargetAssetID)
		}
	}

	findingsBySvc := make(map[string][]model.ScanFinding)
	findingsByDS := make(map[string][]model.ScanFinding)
	posture := map[string]int{
		"sast":       0,
		"dast":       0,
		"sca":        0,
		"secret":     0,
		"iac":        0,
		"misconfig":  0,
		"container":  0,
		"waf_blocks": int(totalWAFBlocks),
		"waf_allows": int(totalWAFAllows),
	}

	for _, f := range allActiveFinds {
		cat := strings.ToLower(strings.TrimSpace(f.Category))
		if _, ok := posture[cat]; ok {
			posture[cat]++
		}
		svcKey := strings.ToLower(strings.TrimSpace(f.Service))
		if svcKey == "" && f.Repo != "" {
			if mappedType, mappedID, ok := meta.MatchAssetMapping(mappings, model.MappingKindRepo, f.Repo); ok && mappedType == model.AssetTypeService {
				svcKey = strings.ToLower(mappedID)
			}
		}
		if svcKey == "" && f.EndpointURL != "" {
			h := extractHostFromEndpoint(f.EndpointURL)
			if mappedType, mappedID, ok := meta.MatchAssetMapping(mappings, model.MappingKindDASTHost, h); ok && mappedType == model.AssetTypeService {
				svcKey = strings.ToLower(mappedID)
			} else if hs, ok := hostToService[h]; ok {
				svcKey = hs
			}
		}
		if svcKey != "" {
			findingsBySvc[svcKey] = append(findingsBySvc[svcKey], f)
		}
		if f.ResourceID != "" {
			if mappedType, mappedID, ok := meta.MatchAssetMapping(mappings, model.MappingKindCloudARNPrefix, f.ResourceID); ok {
				if mappedType == model.AssetTypeDatastore {
					findingsByDS[strings.ToLower(mappedID)] = append(findingsByDS[strings.ToLower(mappedID)], f)
				} else if mappedType == model.AssetTypeService && svcKey == "" {
					findingsBySvc[strings.ToLower(mappedID)] = append(findingsBySvc[strings.ToLower(mappedID)], f)
				}
			}
		}
	}
	snap.findingsBySvc = findingsBySvc

	// Index active Attack Stories & active behavioral anomalies by service.
	storiesBySvc := make(map[string][]model.AttackStory)
	var critStories, highStories int
	for _, st := range stories {
		switch strings.ToLower(st.Severity) {
		case "critical":
			critStories++
		case "high":
			highStories++
		}
		for _, svc := range st.AffectedServices {
			sk := strings.ToLower(strings.TrimSpace(svc))
			if sk != "" {
				storiesBySvc[sk] = append(storiesBySvc[sk], st)
			}
		}
	}

	anomaliesBySvc := make(map[string]int)
	totalAnomalies24h := 0
	for _, sig := range signals24h {
		if sig.Status != model.SignalStatusOpen && sig.Status != model.SignalStatusTriaging && sig.Status != model.SignalStatusEscalated {
			continue
		}
		if sig.Attrs != nil && sig.Attrs["signal_origin"] == "behavioral_anomaly" {
			totalAnomalies24h++
			svcKey := strings.ToLower(strings.TrimSpace(firstNonEmptyAPI(sig.Attrs["service"], sig.Attrs["baseline_scope"])))
			if svcKey == "" && sig.EntityType == "service" {
				svcKey = strings.ToLower(strings.TrimSpace(sig.EntityID))
			}
			if svcKey != "" {
				anomaliesBySvc[svcKey]++
			}
		}
	}

	// Compute strict container drift & deterministic Toxic Combination scores per active service.
	var driftedCount, unscannedCount, verifiedCount int

	// Direct internet-facing set for 2-hop ingress reachability BFS.
	directInternet := make(map[string]bool)
	for low, a := range serviceAssets {
		if a.InternetFacing || wafProtected[low] {
			directInternet[low] = true
		}
	}

	svcNames := make([]string, 0, len(serviceAssets))
	for lowSvc, a := range serviceAssets {
		if !datastores[lowSvc] {
			svcNames = append(svcNames, a.AssetID)
		}
	}
	allDrifts, _ := s.coord.Meta().ComputeAllServiceDrifts(ctx, tenantID, svcNames, nowNS)

	for lowSvc, a := range serviceAssets {
		if datastores[lowSvc] {
			continue
		}
		svcName := a.AssetID
		verdict, ok := allDrifts[svcName]
		if !ok {
			verdict = model.DriftVerdict{Service: svcName, Status: model.DriftStatusUnknown}
		}
		snap.driftBySvc[lowSvc] = verdict
		switch verdict.Status {
		case model.DriftStatusDrifted:
			driftedCount++
		case model.DriftStatusUnscanned:
			unscannedCount++
		case model.DriftStatusVerified:
			verifiedCount++
		}

		// Compute Toxic Combination points with transparent factors[].
		score := 0
		var factors []model.ToxicFactor
		isInternet := false

		// Factor 1: +25 Internet-Facing (direct or within 2 hops from WAF/edge)
		if directInternet[lowSvc] {
			isInternet = true
			score += 25
			detail := "Receives direct edge/public ingress"
			if wafProtected[lowSvc] {
				detail = "Exposed behind WAF perimeter"
			}
			factors = append(factors, model.ToxicFactor{
				Kind:   "internet_facing",
				Label:  "Internet-Facing",
				Points: 25,
				Detail: detail,
			})
		} else if via := findTwoHopOrigin(lowSvc, revAdj, directInternet); via != "" {
			isInternet = true
			score += 25
			viaName := via
			if cn, ok := canonicalName[via]; ok {
				viaName = cn
			}
			factors = append(factors, model.ToxicFactor{
				Kind:   "internet_facing",
				Label:  fmt.Sprintf("Internet-Facing (via %s)", viaName),
				Points: 25,
				Detail: fmt.Sprintf("Reachable within 2 hops from internet-facing %s", viaName),
			})
		}

		// Factor 2: +25 Active Critical/High Attack Story
		svcStories := storiesBySvc[lowSvc]
		var topStoryID string
		hasHighCritStory := false
		for _, st := range svcStories {
			sev := strings.ToLower(st.Severity)
			if sev == "critical" || sev == "high" {
				hasHighCritStory = true
				if topStoryID == "" {
					topStoryID = st.ID
				}
			}
		}
		if hasHighCritStory {
			score += 25
			factors = append(factors, model.ToxicFactor{
				Kind:   "active_story",
				Label:  fmt.Sprintf("Active Attack Story (%d)", len(svcStories)),
				Points: 25,
				Detail: svcStories[0].Title,
			})
		}

		// Bounded 2-hop BFS to downstream datastores (needed both for Factor 3 datastore findings & Factor 5 reachability).
		reachedDS, dsHopDesc := findTwoHopDatastores(lowSvc, fwdAdj, datastores, canonicalName)

		// Factor 3: +20 Critical/High Open Finding across any of the 7 pillars (on service OR directly reached datastore).
		svcFinds := findingsBySvc[lowSvc]
		seenFindID := make(map[string]bool, len(svcFinds))
		totalOpenFinds := 0
		var critFinds, highFinds int
		var topFindingID string
		var topFindingLabel string
		for _, f := range svcFinds {
			seenFindID[f.ID] = true
			totalOpenFinds++
			if f.Severity == "critical" {
				critFinds++
				if topFindingID == "" {
					topFindingID = f.ID
					topFindingLabel = fmt.Sprintf("Critical %s", strings.ToUpper(f.Category))
				}
			} else if f.Severity == "high" {
				highFinds++
				if topFindingID == "" {
					topFindingID = f.ID
					topFindingLabel = fmt.Sprintf("High %s", strings.ToUpper(f.Category))
				}
			}
		}
		for _, ds := range reachedDS {
			for _, f := range findingsByDS[strings.ToLower(ds)] {
				if seenFindID[f.ID] {
					continue
				}
				seenFindID[f.ID] = true
				totalOpenFinds++
				if f.Severity == "critical" {
					critFinds++
					if topFindingID == "" {
						topFindingID = f.ID
						topFindingLabel = fmt.Sprintf("Critical %s on %s", strings.ToUpper(f.Category), ds)
					}
				} else if f.Severity == "high" {
					highFinds++
					if topFindingID == "" {
						topFindingID = f.ID
						topFindingLabel = fmt.Sprintf("High %s on %s", strings.ToUpper(f.Category), ds)
					}
				}
			}
		}
		if critFinds > 0 || highFinds > 0 {
			score += 20
			factors = append(factors, model.ToxicFactor{
				Kind:   "finding",
				Label:  firstNonEmptyAPI(topFindingLabel, "Critical/High Finding"),
				Points: 20,
				Detail: fmt.Sprintf("%d critical, %d high open findings", critFinds, highFinds),
			})
		}

		// Factor 4: +15 Behavioral Anomaly (24h) OR strict Image Drift (drifted/unscanned).
		anomCount := anomaliesBySvc[lowSvc]
		hasDrift := verdict.Status == model.DriftStatusDrifted || verdict.Status == model.DriftStatusUnscanned
		if anomCount > 0 || hasDrift {
			score += 15
			lbl := "Behavioral Anomaly"
			det := fmt.Sprintf("%d active behavioral anomaly signal(s)", anomCount)
			if hasDrift && anomCount > 0 {
				lbl = fmt.Sprintf("Image %s + Anomaly", titleCaseWord(verdict.Status))
				det = verdict.Reason
			} else if hasDrift {
				lbl = fmt.Sprintf("Image %s", titleCaseWord(verdict.Status))
				det = verdict.Reason
			}
			factors = append(factors, model.ToxicFactor{
				Kind:   "anomaly_or_drift",
				Label:  lbl,
				Points: 15,
				Detail: det,
			})
		}

		// Factor 5: +15 Sensitive Data Reachability (within 2 hops).
		if len(reachedDS) > 0 {
			score += 15
			factors = append(factors, model.ToxicFactor{
				Kind:   "datastore_reachability",
				Label:  dsHopDesc,
				Points: 15,
				Detail: fmt.Sprintf("Reaches %s", strings.Join(reachedDS, ", ")),
			})
		}

		tcSev := "medium"
		if score >= 80 {
			tcSev = "critical"
		} else if score >= 65 {
			tcSev = "high"
		}
		tc := model.ToxicCombination{
			Service:          svcName,
			Environment:      a.Environment,
			Score:            score,
			Severity:         tcSev,
			InternetFacing:   isInternet,
			DriftStatus:      verdict.Status,
			OpenFindings:     totalOpenFinds,
			CriticalFindings: critFinds,
			HighFindings:     highFinds,
			ActiveStories:    len(svcStories),
			AnomalyCount:     anomCount,
			Datastores:       reachedDS,
			Factors:          factors,
			TopFindingID:     topFindingID,
			TopStoryID:       topStoryID,
		}
		snap.toxicBySvc[lowSvc] = tc
		if score >= 55 {
			snap.toxicList = append(snap.toxicList, tc)
		}
	}

	sort.Slice(snap.toxicList, func(i, j int) bool {
		if snap.toxicList[i].Score != snap.toxicList[j].Score {
			return snap.toxicList[i].Score > snap.toxicList[j].Score
		}
		return snap.toxicList[i].Service < snap.toxicList[j].Service
	})

	topSvc, topScore := "", 0
	if len(snap.toxicList) > 0 {
		topSvc = snap.toxicList[0].Service
		topScore = snap.toxicList[0].Score
	}

	snap.summary = commandSitrepSummary{
		ActiveStories:     len(stories),
		CriticalStories:   critStories,
		HighStories:       highStories,
		ToxicCount:        len(snap.toxicList),
		TopToxicService:   topSvc,
		TopToxicScore:     topScore,
		DriftedServices:   driftedCount,
		UnscannedServices: unscannedCount,
		VerifiedServices:  verifiedCount,
		Anomalies24h:      totalAnomalies24h,
		Posture:           posture,
	}

	return snap, nil
}

// --- HTTP Handlers ---

// GetSitrep builds the Command Center posture sitrep for a tenant (shared by HTTP and MCP).
func (s *Server) GetSitrep(ctx context.Context, tenantID, rawRange string) (any, error) {
	return s.buildSitrepPayload(ctx, tenantID, rawRange, "")
}

func (s *Server) buildSitrepPayload(ctx context.Context, tenantID, rawRange, section string) (map[string]any, error) {
	snap, err := s.buildCommandFleet(ctx, tenantID, rawRange)
	if err != nil {
		return nil, err
	}

	section = strings.ToLower(strings.TrimSpace(section))
	stories := snap.stories
	if stories == nil {
		stories = []model.AttackStory{}
	}
	toxics := snap.toxicList
	if toxics == nil {
		toxics = []model.ToxicCombination{}
	}

	resp := map[string]any{
		"range":        snap.rangeLabel,
		"generated_at": snap.nowNS,
	}
	switch section {
	case "summary":
		resp["summary"] = snap.summary
	case "stories":
		resp["stories"] = stories
	case "toxic":
		resp["toxic_combinations"] = toxics
	case "graph":
		resp["graph"] = buildCommandGraph(snap)
	default:
		resp["summary"] = snap.summary
		resp["stories"] = stories
		resp["toxic_combinations"] = toxics
	}
	return resp, nil
}

func (s *Server) handleCommandSitrep(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	resp, err := s.buildSitrepPayload(r.Context(), p.TenantID, q.Get("range"), q.Get("section"))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCommandGraph(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	snap, err := s.buildCommandFleet(r.Context(), p.TenantID, r.URL.Query().Get("range"))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, buildCommandGraph(snap))
}

func buildCommandGraph(snap *commandFleetSnapshot) commandGraphResponse {
	nodeMap := make(map[string]commandGraphNode)
	edgeMap := make(map[string]commandGraphEdge)

	// Index topology RED metrics per service.
	redBySvc := make(map[string]traces.ServiceNode, len(snap.topo.Nodes))
	for _, n := range snap.topo.Nodes {
		redBySvc[strings.ToLower(n.Service)] = n
	}

	// Index baseline states for highlighting anomalous egress / rogue TLS CA edges.
	baseState := make(map[string]string, len(snap.baselines))
	for _, b := range snap.baselines {
		baseState[strings.ToLower(b.ScopeKey)+"|"+b.Kind+"|"+b.Value] = b.State
	}

	// Index non-zero critical/high posture counts per service (including dast_host & cloud_arn_prefix mapped findings).
	postureBySvc := make(map[string]map[string]int)
	for sk, fnds := range snap.findingsBySvc {
		for _, f := range fnds {
			if f.Severity != "critical" && f.Severity != "high" {
				continue
			}
			if postureBySvc[sk] == nil {
				postureBySvc[sk] = map[string]int{}
			}
			postureBySvc[sk][f.Category]++
		}
	}

	// Index active container counts per service.
	ctrBySvc := make(map[string]int)
	datastores := make(map[string]bool)
	for _, a := range snap.assets {
		switch a.AssetType {
		case model.AssetTypeContainer:
			if a.Service != "" {
				ctrBySvc[strings.ToLower(a.Service)]++
			}
		case model.AssetTypeDatastore:
			datastores[strings.ToLower(a.AssetID)] = true
		}
	}
	for _, n := range snap.topo.Nodes {
		ln := strings.ToLower(n.Service)
		if strings.Contains(ln, "postgres") || strings.Contains(ln, "redis") || strings.HasSuffix(ln, "-db") || strings.HasSuffix(ln, "-cache") || strings.HasPrefix(ln, "rds-") {
			datastores[ln] = true
		}
	}

	// 1. Add Layer 1 WAF nodes & WAF -> Service edges.
	wafBlocksByWAF := make(map[string]int64)
	wafCallsByWAF := make(map[string]int64)
	wafForService := make(map[string]string) // lower(service) -> "waf:<id>"
	wafEdgeTotals := make(map[string]*commandGraphEdge)
	for _, ws := range snap.wafStats {
		wafID := firstNonEmptyAPI(ws.WAFID, "aws-waf")
		wafNodeID := "waf:" + wafID
		wafBlocksByWAF[wafID] += ws.BlockedCount
		wafCallsByWAF[wafID] += ws.BlockedCount + ws.AllowedCount
		if _, ok := nodeMap[wafNodeID]; !ok {
			st := "ok"
			if ws.BlockedCount > 0 {
				st = "warn"
			}
			nodeMap[wafNodeID] = commandGraphNode{
				ID:             wafNodeID,
				AssetType:      model.AssetTypeWAF,
				AssetID:        wafID,
				Label:          wafID,
				Layer:          1,
				Status:         st,
				InternetFacing: true,
			}
		}
		if ws.Service != "" {
			if _, ok := wafForService[strings.ToLower(ws.Service)]; !ok {
				wafForService[strings.ToLower(ws.Service)] = wafNodeID
			}
			targetNodeID := "service:" + ws.Service
			ek := wafNodeID + "->" + targetNodeID
			e := wafEdgeTotals[ek]
			if e == nil {
				e = &commandGraphEdge{
					ID:     ek,
					Source: wafNodeID,
					Target: targetNodeID,
					Kind:   "waf_traffic",
				}
				wafEdgeTotals[ek] = e
			}
			e.BlockedCount += ws.BlockedCount
			e.Calls += ws.AllowedCount + ws.BlockedCount
		}
	}
	for wafID, blk := range wafBlocksByWAF {
		n := nodeMap["waf:"+wafID]
		n.WAFBlocks = blk
		n.Calls = wafCallsByWAF[wafID]
		if blk > 0 {
			n.Status = "warn"
		}
		nodeMap["waf:"+wafID] = n
	}
	for ek, e := range wafEdgeTotals {
		if e.BlockedCount > 0 {
			e.Badge = fmt.Sprintf("%d blocked", e.BlockedCount)
			e.Kind = "waf_attack"
		}
		edgeMap[ek] = *e
	}

	// 2. Add Layer 0 Actor nodes from active Attack Stories -> matching WAF or targeted service.
	var sortedWAFNodeIDs []string
	for id, n := range nodeMap {
		if n.AssetType == model.AssetTypeWAF {
			sortedWAFNodeIDs = append(sortedWAFNodeIDs, id)
		}
	}
	sort.Strings(sortedWAFNodeIDs)
	defaultWAFID := ""
	if len(sortedWAFNodeIDs) > 0 {
		defaultWAFID = sortedWAFNodeIDs[0]
	}

	for _, st := range snap.stories {
		if st.PrimaryActor == "" {
			continue
		}
		actorID := "actor:" + st.PrimaryActor
		if _, ok := nodeMap[actorID]; !ok {
			nodeMap[actorID] = commandGraphNode{
				ID:            actorID,
				AssetType:     model.AssetTypeActor,
				AssetID:       st.PrimaryActor,
				Label:         st.PrimaryActor,
				Layer:         0,
				Status:        "critical",
				ActiveStories: 1,
			}
		} else {
			n := nodeMap[actorID]
			n.ActiveStories++
			nodeMap[actorID] = n
		}
		targetID := ""
		// Prefer a WAF that directly corresponds to or protects an affected service.
		for _, svc := range st.AffectedServices {
			if _, isWAF := nodeMap["waf:"+svc]; isWAF {
				targetID = "waf:" + svc
				break
			}
			if wNode, ok := wafForService[strings.ToLower(svc)]; ok {
				targetID = wNode
				break
			}
		}
		if targetID == "" && len(st.AffectedServices) > 0 {
			// Internal actors (user:*) or non-WAF services (e.g. sshd) connect directly to the targeted service.
			targetID = "service:" + st.AffectedServices[0]
		}
		if targetID == "" {
			targetID = defaultWAFID
		}
		if targetID != "" {
			ek := actorID + "->" + targetID
			edgeMap[ek] = commandGraphEdge{
				ID:        ek,
				Source:    actorID,
				Target:    targetID,
				Kind:      "waf_attack",
				Anomalous: true,
				Badge:     strings.ToUpper(st.Severity),
			}
		}
	}

	// 3. Add Layer 2 Service nodes & Layer 3 Datastore + Outbound Egress nodes.
	ensureServiceNode := func(svcName string, asset *model.RuntimeAsset) {
		low := strings.ToLower(svcName)
		if datastores[low] {
			dsID := "datastore:" + svcName
			red := redBySvc[low]
			errRate := 0.0
			if red.SpanCount > 0 {
				errRate = float64(red.Errors) * 100.0 / float64(red.SpanCount)
			}
			if existing, ok := nodeMap[dsID]; !ok {
				dsStatus := "ok"
				if errRate >= 10 {
					dsStatus = "critical"
				} else if errRate > 0 {
					dsStatus = "warn"
				}
				nodeMap[dsID] = commandGraphNode{
					ID:        dsID,
					AssetType: model.AssetTypeDatastore,
					AssetID:   svcName,
					Label:     svcName,
					Layer:     3,
					Status:    dsStatus,
					Calls:     red.SpanCount,
					Errors:    red.Errors,
					ErrorRate: errRate,
					P95MS:     red.P95MS,
					P99MS:     red.P99MS,
				}
			} else if existing.Calls == 0 && red.SpanCount > 0 {
				existing.Calls = red.SpanCount
				existing.Errors = red.Errors
				existing.ErrorRate = errRate
				existing.P95MS = red.P95MS
				existing.P99MS = red.P99MS
				if errRate >= 10 {
					existing.Status = "critical"
				} else if errRate > 0 && existing.Status == "ok" {
					existing.Status = "warn"
				}
				nodeMap[dsID] = existing
			}
			return
		}
		nid := "service:" + svcName
		if _, ok := nodeMap[nid]; ok {
			return
		}
		red := redBySvc[low]
		errRate := 0.0
		if red.SpanCount > 0 {
			errRate = float64(red.Errors) * 100.0 / float64(red.SpanCount)
		}
		drift := snap.driftBySvc[low]
		tc := snap.toxicBySvc[low]
		status := "ok"
		if tc.Score >= 80 || tc.ActiveStories > 0 || errRate >= 10 {
			status = "critical"
		} else if tc.Score >= 55 || drift.Status == model.DriftStatusDrifted || drift.Status == model.DriftStatusUnscanned || tc.AnomalyCount > 0 || errRate > 0 {
			status = "warn"
		}
		env := tc.Environment
		imgDigest := drift.RunningDigest
		if asset != nil {
			if env == "" {
				env = asset.Environment
			}
			if imgDigest == "" {
				imgDigest = asset.ImageDigest
			}
		}
		nodeMap[nid] = commandGraphNode{
			ID:                nid,
			AssetType:         model.AssetTypeService,
			AssetID:           svcName,
			Label:             svcName,
			Layer:             2,
			Environment:       env,
			Status:            status,
			DriftStatus:       drift.Status,
			InternetFacing:    tc.InternetFacing,
			Calls:             red.SpanCount,
			Errors:            red.Errors,
			ErrorRate:         errRate,
			P95MS:             red.P95MS,
			P99MS:             red.P99MS,
			PostureCounts:     postureBySvc[low],
			ActiveStories:     tc.ActiveStories,
			AnomalyCount:      tc.AnomalyCount,
			ToxicScore:        tc.Score,
			ImageDigest:       imgDigest,
			RunningContainers: ctrBySvc[low],
		}
	}

	for _, a := range snap.assets {
		switch a.AssetType {
		case model.AssetTypeService:
			aCopy := a
			ensureServiceNode(a.AssetID, &aCopy)
			srcID := "service:" + a.AssetID
			if datastores[strings.ToLower(a.AssetID)] {
				continue
			}
			// Outbound egress destinations -> Layer 3 egress nodes
			for _, eg := range a.ObservedEgress {
				st := baseState[strings.ToLower(a.AssetID)+"|"+model.BaselineKindEgressDest+"|"+eg.Host]
				isAnom := st == model.BaselineStateAnomalous
				egID := "egress:" + eg.Host
				hits := eg.HitCount
				if hits <= 0 {
					hits = 1
				}
				if existing, ok := nodeMap[egID]; !ok {
					nSt := "ok"
					if isAnom {
						nSt = "critical"
					}
					nodeMap[egID] = commandGraphNode{
						ID:        egID,
						AssetType: model.AssetTypeEgress,
						AssetID:   eg.Host,
						Label:     eg.Host,
						Layer:     3,
						Status:    nSt,
						Calls:     hits,
					}
				} else {
					existing.Calls += hits
					if isAnom {
						existing.Status = "critical"
					}
					nodeMap[egID] = existing
				}
				ek := srcID + "->" + egID
				edge := commandGraphEdge{
					ID:        ek,
					Source:    srcID,
					Target:    egID,
					Kind:      "egress",
					Calls:     hits,
					Anomalous: isAnom,
				}
				if isAnom {
					edge.Badge = "NEW EGRESS"
				}
				edgeMap[ek] = edge
			}
			// Observed anomalous TLS CA issuers -> annotate or create edge
			for _, tls := range a.ObservedTLSIssuers {
				st := baseState[strings.ToLower(a.AssetID)+"|"+model.BaselineKindTLSIssuer+"|"+tls.UpstreamHost+"|"+tls.Issuer]
				if st != model.BaselineStateAnomalous {
					continue
				}
				egID := "egress:" + tls.UpstreamHost
				tlsHits := tls.HitCount
				if tlsHits <= 0 {
					tlsHits = 1
				}
				if existing, ok := nodeMap[egID]; !ok {
					nodeMap[egID] = commandGraphNode{
						ID:        egID,
						AssetType: model.AssetTypeEgress,
						AssetID:   tls.UpstreamHost,
						Label:     tls.UpstreamHost,
						Layer:     3,
						Status:    "critical",
						Calls:     tlsHits,
					}
				} else {
					existing.Status = "critical"
					if existing.Calls == 0 {
						existing.Calls = tlsHits
					}
					nodeMap[egID] = existing
				}
				ek := srcID + "->" + egID
				edgeMap[ek] = commandGraphEdge{
					ID:        ek,
					Source:    srcID,
					Target:    egID,
					Kind:      "tls_anomaly",
					Calls:     tlsHits,
					Anomalous: true,
					Badge:     "NEW TLS CA",
				}
			}

		case model.AssetTypeDatastore:
			dsID := "datastore:" + a.AssetID
			red := redBySvc[strings.ToLower(a.AssetID)]
			errRate := 0.0
			if red.SpanCount > 0 {
				errRate = float64(red.Errors) * 100.0 / float64(red.SpanCount)
			}
			if _, ok := nodeMap[dsID]; !ok {
				dsStatus := "ok"
				if errRate >= 10 {
					dsStatus = "critical"
				} else if errRate > 0 {
					dsStatus = "warn"
				}
				nodeMap[dsID] = commandGraphNode{
					ID:          dsID,
					AssetType:   model.AssetTypeDatastore,
					AssetID:     a.AssetID,
					Label:       a.AssetID,
					Layer:       3,
					Environment: a.Environment,
					Status:      dsStatus,
					Calls:       red.SpanCount,
					Errors:      red.Errors,
					ErrorRate:   errRate,
					P95MS:       red.P95MS,
					P99MS:       red.P99MS,
				}
			}
		}
	}

	// 4. Add OTLP topology nodes & service->service / service->datastore edges.
	for _, n := range snap.topo.Nodes {
		ensureServiceNode(n.Service, nil)
	}
	for _, e := range snap.topo.Edges {
		ensureServiceNode(e.Source, nil)
		ensureServiceNode(e.Target, nil)
		srcID := "service:" + e.Source
		if datastores[strings.ToLower(e.Source)] {
			srcID = "datastore:" + e.Source
		}
		dstID := "service:" + e.Target
		kind := "service_call"
		if datastores[strings.ToLower(e.Target)] {
			dstID = "datastore:" + e.Target
			kind = "datastore_access"
		}
		ek := srcID + "->" + dstID
		edgeMap[ek] = commandGraphEdge{
			ID:     ek,
			Source: srcID,
			Target: dstID,
			Kind:   kind,
			Calls:  e.Calls,
			Errors: e.Errors,
			P95MS:  e.P95MS,
			P99MS:  e.P99MS,
		}
	}
	// Also link services to datastores observed via explicit db_host mappings or streaming span datastore hints.
	for _, h := range snap.dbHints {
		if h.Service == "" {
			continue
		}
		ds := resolveDatastoreHintName(h, snap.mappings)
		if ds != "" && !strings.EqualFold(ds, h.Service) {
			ensureServiceNode(h.Service, nil)
			dsNodeID := "datastore:" + ds
			if _, ok := nodeMap[dsNodeID]; !ok {
				red := redBySvc[strings.ToLower(ds)]
				nodeMap[dsNodeID] = commandGraphNode{
					ID:        dsNodeID,
					AssetType: model.AssetTypeDatastore,
					AssetID:   ds,
					Label:     ds,
					Layer:     3,
					Status:    "ok",
					Calls:     red.SpanCount,
					Errors:    red.Errors,
					P95MS:     red.P95MS,
					P99MS:     red.P99MS,
				}
			}
			srcID := "service:" + h.Service
			if datastores[strings.ToLower(h.Service)] {
				continue
			}
			ek := srcID + "->" + dsNodeID
			if _, ok := edgeMap[ek]; !ok {
				edgeMap[ek] = commandGraphEdge{
					ID:     ek,
					Source: srcID,
					Target: dsNodeID,
					Kind:   "datastore_access",
					Calls:  1,
				}
			}
		}
	}

	// Ensure WAF edge targets exist as nodes too.
	for _, e := range edgeMap {
		if strings.HasPrefix(e.Target, "service:") {
			svcName := strings.TrimPrefix(e.Target, "service:")
			ensureServiceNode(svcName, nil)
		}
	}

	nodes := make([]commandGraphNode, 0, len(nodeMap))
	for _, n := range nodeMap {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Layer != nodes[j].Layer {
			return nodes[i].Layer < nodes[j].Layer
		}
		if nodes[i].ToxicScore != nodes[j].ToxicScore {
			return nodes[i].ToxicScore > nodes[j].ToxicScore
		}
		return nodes[i].Label < nodes[j].Label
	})

	edges := make([]commandGraphEdge, 0, len(edgeMap))
	for _, e := range edgeMap {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })

	return commandGraphResponse{
		Range: snap.rangeLabel,
		Nodes: nodes,
		Edges: edges,
	}
}

// InspectAsset builds the full Code-to-Runtime Asset Inspector dossier (shared by HTTP and MCP).
func (s *Server) InspectAsset(ctx context.Context, tenantID, assetType, assetID, rawRange string) (any, error) {
	assetType = strings.ToLower(strings.TrimSpace(assetType))
	rawID := strings.TrimSpace(assetID)
	if assetType == "" || rawID == "" {
		return nil, errors.New("assetType and assetId are required")
	}
	return s.buildAssetDossier(ctx, tenantID, assetType, rawID, rawRange)
}

func (s *Server) handleCommandAssetDossier(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	assetType := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "assetType")))
	rawID := strings.TrimSpace(chi.URLParam(r, "*"))
	if unesc, err := url.PathUnescape(rawID); err == nil && unesc != "" {
		rawID = unesc
	}
	if assetType == "" || rawID == "" {
		writeJSONError(w, http.StatusBadRequest, "assetType and assetId are required")
		return
	}

	dossier, err := s.buildAssetDossier(r.Context(), p.TenantID, assetType, rawID, r.URL.Query().Get("range"))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dossier)
}

func (s *Server) buildAssetDossier(ctx context.Context, tenantID, assetType, rawID, rawRange string) (commandAssetDossier, error) {
	snap, err := s.buildCommandFleet(ctx, tenantID, rawRange)
	if err != nil {
		return commandAssetDossier{}, err
	}

	// Resolve explicit ARN / host / db_host mapping when callers deep-link with a cloud ARN or external host.
	effectiveType := assetType
	effectiveID := rawID
	resolvedTarget := ""
	if strings.HasPrefix(strings.ToLower(rawID), "arn:") {
		if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindCloudARNPrefix, rawID); ok {
			effectiveType = mt
			effectiveID = mid
			resolvedTarget = mt + ":" + mid
		}
	} else if assetType == model.AssetTypeService {
		if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindWAFHost, rawID); ok {
			effectiveType = mt
			effectiveID = mid
			resolvedTarget = mt + ":" + mid
		} else if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindDASTHost, rawID); ok {
			effectiveType = mt
			effectiveID = mid
			resolvedTarget = mt + ":" + mid
		}
	} else if assetType == model.AssetTypeDatastore {
		if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindDBHost, rawID); ok {
			effectiveType = mt
			effectiveID = mid
			resolvedTarget = mt + ":" + mid
		}
	}

	asset, _ := s.coord.Meta().GetRuntimeAsset(ctx, tenantID, effectiveType, effectiveID)
	if asset == nil && effectiveID != rawID {
		asset, _ = s.coord.Meta().GetRuntimeAsset(ctx, tenantID, assetType, rawID)
	}

	dossier := commandAssetDossier{
		AssetType:          assetType,
		AssetID:            rawID,
		ResolvedTarget:     resolvedTarget,
		Asset:              asset,
		RED:                map[string]any{"calls": 0, "errors": 0, "error_rate": 0.0, "p95_ms": 0.0, "p99_ms": 0.0},
		WAF:                map[string]any{"blocked_count": 0, "allowed_count": 0, "range": snap.rangeLabel},
		Containers:         []model.RuntimeAsset{},
		ObservedEgress:     []model.ObservedDestination{},
		ObservedTLSIssuers: []model.ObservedTLSIssuer{},
		Findings:           []model.ScanFinding{},
		FindingsByCategory: map[string][]model.ScanFinding{},
		Stories:            []model.AttackStory{},
		RecentSignals:      []model.SecuritySignal{},
		RecentTraces:       []commandTraceSummary{},
		Mappings:           []model.AssetMapping{},
	}

	// Attach mappings targeting this asset or matching rawID.
	for _, m := range snap.mappings {
		if (strings.EqualFold(m.TargetAssetType, effectiveType) && strings.EqualFold(m.TargetAssetID, effectiveID)) ||
			strings.EqualFold(m.Pattern, rawID) {
			dossier.Mappings = append(dossier.Mappings, m)
			if m.MatchKind == model.MappingKindRepo && m.Pattern != "" {
				dossier.LinkedRepos = appendUniqueStrSlice(dossier.LinkedRepos, m.Pattern)
			}
		}
	}

	// RED metrics & recent traces for service / datastore
	for _, n := range snap.topo.Nodes {
		if strings.EqualFold(n.Service, effectiveID) {
			errRate := 0.0
			if n.SpanCount > 0 {
				errRate = float64(n.Errors) * 100.0 / float64(n.SpanCount)
			}
			dossier.RED = map[string]any{
				"calls":      n.SpanCount,
				"errors":     n.Errors,
				"error_rate": errRate,
				"p95_ms":     n.P95MS,
				"p99_ms":     n.P99MS,
			}
			break
		}
	}

	// Windowed WAF stats for this service or WAF edge.
	var wafBlocked, wafAllowed int64
	for _, ws := range snap.wafStats {
		if (effectiveType == model.AssetTypeWAF && strings.EqualFold(ws.WAFID, effectiveID)) ||
			strings.EqualFold(ws.Service, effectiveID) {
			wafBlocked += ws.BlockedCount
			wafAllowed += ws.AllowedCount
		}
	}
	dossier.WAF = map[string]any{
		"blocked_count": wafBlocked,
		"allowed_count": wafAllowed,
		"range":         snap.rangeLabel,
	}

	// Service-specific containers, strict drift, toxic score, and hydrated egress/TLS baselines.
	egressCallers := make(map[string]bool)
	if effectiveType == model.AssetTypeService {
		if verdict, ok := snap.driftBySvc[strings.ToLower(effectiveID)]; ok {
			v := verdict
			dossier.Drift = &v
		} else {
			v, _ := s.coord.Meta().ComputeServiceDrift(ctx, tenantID, effectiveID, snap.nowNS)
			dossier.Drift = &v
		}
		if tc, ok := snap.toxicBySvc[strings.ToLower(effectiveID)]; ok {
			tCopy := tc
			dossier.Toxic = &tCopy
		}
		if ctrs, err := s.coord.Meta().ListActiveContainersForService(ctx, tenantID, effectiveID, snap.nowNS); err == nil && len(ctrs) > 0 {
			dossier.Containers = ctrs
		}

		// Hydrate egress & TLS issuers with persisted baseline state.
		baseState := make(map[string]string)
		for _, b := range snap.baselines {
			if strings.EqualFold(b.ScopeKey, effectiveID) {
				baseState[b.Kind+"|"+b.Value] = b.State
			}
		}
		if asset != nil {
			for _, eg := range asset.ObservedEgress {
				eg.State = firstNonEmptyAPI(baseState[model.BaselineKindEgressDest+"|"+eg.Host], model.BaselineStateBaseline)
				eg.ScopeKey = effectiveID
				dossier.ObservedEgress = append(dossier.ObservedEgress, eg)
			}
			for _, tls := range asset.ObservedTLSIssuers {
				tls.State = firstNonEmptyAPI(baseState[model.BaselineKindTLSIssuer+"|"+tls.UpstreamHost+"|"+tls.Issuer], model.BaselineStateBaseline)
				tls.ScopeKey = effectiveID
				dossier.ObservedTLSIssuers = append(dossier.ObservedTLSIssuers, tls)
			}
		}
	} else if effectiveType == model.AssetTypeEgress {
		// Hydrate egress/TLS observations across every active service contacting this outbound host.
		baseStateAll := make(map[string]string, len(snap.baselines))
		for _, b := range snap.baselines {
			baseStateAll[strings.ToLower(b.ScopeKey)+"|"+b.Kind+"|"+b.Value] = b.State
		}
		var totalHits int64
		for _, a := range snap.assets {
			if a.AssetType != model.AssetTypeService {
				continue
			}
			for _, eg := range a.ObservedEgress {
				if !strings.EqualFold(eg.Host, effectiveID) {
					continue
				}
				egressCallers[strings.ToLower(a.AssetID)] = true
				eg.State = firstNonEmptyAPI(baseStateAll[strings.ToLower(a.AssetID)+"|"+model.BaselineKindEgressDest+"|"+eg.Host], model.BaselineStateBaseline)
				eg.ScopeKey = a.AssetID
				dossier.ObservedEgress = append(dossier.ObservedEgress, eg)
				if eg.HitCount > 0 {
					totalHits += eg.HitCount
				} else {
					totalHits++
				}
			}
			for _, tls := range a.ObservedTLSIssuers {
				if !strings.EqualFold(tls.UpstreamHost, effectiveID) {
					continue
				}
				egressCallers[strings.ToLower(a.AssetID)] = true
				tls.State = firstNonEmptyAPI(baseStateAll[strings.ToLower(a.AssetID)+"|"+model.BaselineKindTLSIssuer+"|"+tls.UpstreamHost+"|"+tls.Issuer], model.BaselineStateBaseline)
				tls.ScopeKey = a.AssetID
				dossier.ObservedTLSIssuers = append(dossier.ObservedTLSIssuers, tls)
				if totalHits == 0 {
					if tls.HitCount > 0 {
						totalHits += tls.HitCount
					} else {
						totalHits++
					}
				}
			}
		}
		if totalHits > 0 {
			dossier.RED["calls"] = totalHits
		}
	}

	// Link findings across all 7 pillars (service, observed_hosts, explicit asset_mappings, resource_id ARN,
	// container image digest, commit_sha, and runtime span code.filepath / http.route matching).
	ctrDigests := make(map[string]bool)
	commitSHAs := make(map[string]bool)
	for _, ctr := range dossier.Containers {
		if ctr.ImageDigest != "" {
			ctrDigests[strings.ToLower(ctr.ImageDigest)] = true
		}
		if ctr.CommitSHA != "" {
			commitSHAs[strings.ToLower(ctr.CommitSHA)] = true
		}
	}
	obsHosts := make(map[string]bool)
	if asset != nil {
		if asset.CommitSHA != "" {
			commitSHAs[strings.ToLower(asset.CommitSHA)] = true
		}
		for _, h := range asset.ObservedHosts {
			obsHosts[strings.ToLower(h)] = true
		}
	}
	// Fetch recent spans on demand for dossier-level code.filepath/route correlation and recent traces.
	var dossierSpans []model.SpanRecord
	if effectiveType == model.AssetTypeService || effectiveType == model.AssetTypeDatastore {
		dossierSpans, _ = s.coord.FetchTenantSpans(ctx, tenantID, snap.sinceNS, snap.nowNS+int64(time.Minute))
		sort.Slice(dossierSpans, func(i, j int) bool {
			return dossierSpans[i].Timestamp < dossierSpans[j].Timestamp
		})
	}

	var spanFileHints []string
	spanRoutes := make(map[string]bool)
	if effectiveType == model.AssetTypeService {
		for _, sp := range dossierSpans {
			if !strings.EqualFold(sp.Service, effectiveID) || len(sp.Attrs) == 0 {
				continue
			}
			if fp := strings.TrimSpace(sp.Attrs["code.filepath"]); fp != "" {
				spanFileHints = appendUniqueStrSlice(spanFileHints, strings.ToLower(strings.ReplaceAll(fp, "\\", "/")))
			}
			if st := strings.TrimSpace(sp.Attrs["exception.stacktrace"]); st != "" {
				spanFileHints = appendUniqueStrSlice(spanFileHints, strings.ToLower(strings.ReplaceAll(st, "\\", "/")))
			}
			for _, rk := range []string{"http.route", "http.target", "url.path"} {
				if rt := strings.TrimSpace(sp.Attrs[rk]); rt != "" {
					if qIdx := strings.IndexByte(rt, '?'); qIdx >= 0 {
						rt = rt[:qIdx]
					}
					if rt != "" && rt != "/" {
						spanRoutes[strings.ToLower(rt)] = true
					}
				}
			}
		}
	}

	for _, f := range snap.openFinds {
		matched := false
		switch effectiveType {
		case model.AssetTypeService:
			if strings.EqualFold(f.Service, effectiveID) {
				matched = true
			} else if f.Service == "" && f.Repo != "" {
				if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindRepo, f.Repo); ok && mt == model.AssetTypeService && strings.EqualFold(mid, effectiveID) {
					matched = true
				}
			}
			if !matched && f.ImageDigest != "" && ctrDigests[strings.ToLower(f.ImageDigest)] {
				matched = true
			} else if !matched && f.CommitSHA != "" && commitSHAs[strings.ToLower(f.CommitSHA)] && f.Service == "" {
				matched = true
			} else if !matched && f.ResourceID != "" {
				if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindCloudARNPrefix, f.ResourceID); ok && mt == model.AssetTypeService && strings.EqualFold(mid, effectiveID) {
					matched = true
				}
			}
			if !matched && f.EndpointURL != "" {
				h := extractHostFromEndpoint(f.EndpointURL)
				if obsHosts[h] {
					matched = true
				} else if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindDASTHost, h); ok && mt == model.AssetTypeService && strings.EqualFold(mid, effectiveID) {
					matched = true
				} else if epPath := extractPathFromEndpoint(f.EndpointURL); epPath != "" && spanRoutes[epPath] {
					matched = true
				}
			}
			if !matched && f.FilePath != "" && len(spanFileHints) > 0 {
				normF := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(f.FilePath, "\\", "/"), "./"))
				for _, hint := range spanFileHints {
					if strings.HasSuffix(hint, normF) || strings.Contains(hint, normF) {
						matched = true
						break
					}
				}
			}
		case model.AssetTypeDatastore:
			if strings.EqualFold(f.ResourceID, rawID) || strings.EqualFold(f.ResourceID, effectiveID) || strings.EqualFold(f.Service, effectiveID) {
				matched = true
			} else if f.ResourceID != "" {
				if mt, mid, ok := meta.MatchAssetMapping(snap.mappings, model.MappingKindCloudARNPrefix, f.ResourceID); ok && mt == model.AssetTypeDatastore && strings.EqualFold(mid, effectiveID) {
					matched = true
				}
			}
		default:
			if strings.EqualFold(f.Service, effectiveID) || strings.EqualFold(f.ResourceID, rawID) {
				matched = true
			}
		}
		if matched {
			dossier.Findings = append(dossier.Findings, f)
			dossier.FindingsByCategory[f.Category] = append(dossier.FindingsByCategory[f.Category], f)
		}
	}

	// Recent signals (up to 15).
	egressSignalIDs := make(map[string]bool)
	for _, sig := range snap.signals24h {
		if len(dossier.RecentSignals) >= 15 {
			break
		}
		sigSvc := ""
		if sig.Attrs != nil {
			sigSvc = firstNonEmptyAPI(sig.Attrs["service"], sig.Attrs["baseline_scope"])
		}
		matched := strings.EqualFold(sigSvc, effectiveID) ||
			strings.EqualFold(sig.EntityID, effectiveID) ||
			strings.EqualFold(sig.EntityID, strings.TrimPrefix(rawID, "ip:"))
		if !matched && effectiveType == model.AssetTypeEgress && sig.Attrs != nil {
			dstHost := strings.TrimSpace(sig.Attrs["dst_host"])
			upHost := strings.TrimSpace(sig.Attrs["upstream_host"])
			bVal := strings.TrimSpace(sig.Attrs["baseline_value"])
			if strings.EqualFold(dstHost, effectiveID) ||
				strings.EqualFold(upHost, effectiveID) ||
				strings.EqualFold(bVal, effectiveID) ||
				strings.HasPrefix(strings.ToLower(bVal), strings.ToLower(effectiveID)+"|") {
				matched = true
				egressSignalIDs[sig.ID] = true
			}
		}
		if matched {
			dossier.RecentSignals = append(dossier.RecentSignals, sig)
		}
	}

	// Linked Attack Stories.
	wafProtectedSvcs := make(map[string]bool)
	if effectiveType == model.AssetTypeWAF {
		for _, ws := range snap.wafStats {
			if strings.EqualFold(firstNonEmptyAPI(ws.WAFID, "aws-waf"), effectiveID) && ws.Service != "" {
				wafProtectedSvcs[strings.ToLower(ws.Service)] = true
			}
		}
	}
	for _, st := range snap.stories {
		if effectiveType == model.AssetTypeActor && strings.EqualFold(st.PrimaryActor, rawID) {
			dossier.Stories = append(dossier.Stories, st)
			continue
		}
		linked := false
		for _, svc := range st.AffectedServices {
			lowSvc := strings.ToLower(svc)
			if strings.EqualFold(svc, effectiveID) || strings.EqualFold(svc, rawID) ||
				(effectiveType == model.AssetTypeEgress && egressCallers[lowSvc]) ||
				(effectiveType == model.AssetTypeWAF && wafProtectedSvcs[lowSvc]) {
				linked = true
				break
			}
		}
		if !linked && len(egressSignalIDs) > 0 {
			for _, sid := range st.SignalIDs {
				if egressSignalIDs[sid] {
					linked = true
					break
				}
			}
		}
		if !linked {
			for _, ast := range st.AffectedAssets {
				if strings.EqualFold(ast, effectiveID) || strings.EqualFold(ast, rawID) {
					linked = true
					break
				}
			}
		}
		if linked {
			dossier.Stories = append(dossier.Stories, st)
		}
	}

	// Recent traces (up to 12, prioritizing error spans).
	seenTrace := make(map[string]bool)
	for _, errOnly := range []bool{true, false} {
		for i := len(dossierSpans) - 1; i >= 0 && len(dossier.RecentTraces) < 12; i-- {
			sp := dossierSpans[i]
			if sp.TraceID == "" || seenTrace[sp.TraceID] {
				continue
			}
			if !strings.EqualFold(sp.Service, effectiveID) && !(effectiveType == model.AssetTypeDatastore && strings.EqualFold(sp.Attrs["db.name"], effectiveID)) {
				continue
			}
			isErr := strings.EqualFold(sp.StatusCode, "ERROR")
			if errOnly && !isErr {
				continue
			}
			seenTrace[sp.TraceID] = true
			dossier.RecentTraces = append(dossier.RecentTraces, commandTraceSummary{
				TraceID:    sp.TraceID,
				SpanID:     sp.SpanID,
				Operation:  sp.Operation,
				StatusCode: sp.StatusCode,
				DurationMS: float64(sp.DurationNS) / 1e6,
				Timestamp:  sp.Timestamp,
			})
		}
	}

	return dossier, nil
}

func (s *Server) handleListCommandStories(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	q := r.URL.Query()
	limit := parseIntParam(q.Get("limit"), 100, 1000)
	stories, err := s.coord.Meta().ListAttackStories(r.Context(), p.TenantID, model.StoryFilter{
		Status:   strings.TrimSpace(q.Get("status")),
		Severity: strings.TrimSpace(q.Get("severity")),
		Service:  strings.TrimSpace(q.Get("service")),
		Actor:    strings.TrimSpace(q.Get("actor")),
		Limit:    limit,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if stories == nil {
		stories = []model.AttackStory{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"stories": stories})
}

func (s *Server) handleGetCommandStory(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	story, err := s.coord.Meta().GetAttackStory(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "attack story not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"story": story})
}

func (s *Server) handleUpdateCommandStoryStatus(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var body struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	updated, err := s.coord.Stories().UpdateStatus(r.Context(), p.TenantID, id, body.Status)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "attack story not found")
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "story.triage", "attack_story", id, "ok", nil, map[string]any{"status": updated.Status})
	writeJSON(w, http.StatusOK, map[string]any{"story": updated})
}

func (s *Server) handlePromoteCommandStory(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var body struct {
		Assignee string `json:"assignee"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		_ = decodeJSON(w, r, &body)
	}
	assignee := strings.TrimSpace(body.Assignee)
	if assignee == "" && p.Email != "" {
		assignee = p.Email
	}
	c, err := s.coord.Stories().PromoteToCase(r.Context(), p.TenantID, id, assignee)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "attack story not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	story, _ := s.coord.Meta().GetAttackStory(r.Context(), p.TenantID, id)
	s.recordAudit(r, p, "story.promote", "attack_story", id, "ok", nil, map[string]any{"case_id": c.ID, "assignee": assignee})
	writeJSON(w, http.StatusOK, map[string]any{"case": c, "story": story})
}

func (s *Server) handleTrustCommandBaseline(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		ScopeKey string `json:"scope_key"`
		Kind     string `json:"kind"`
		Value    string `json:"value"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	nowNS := time.Now().UTC().UnixNano()
	b, err := s.coord.Meta().TrustBaseline(r.Context(), p.TenantID, body.ScopeKey, body.Kind, body.Value, nowNS)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Resolve any open/triaging behavioral anomaly signals for this exact trusted baseline key
	// so Sitrep Anomalies24h and Toxic Combination +15 points clear immediately.
	if sigs, sErr := s.coord.Meta().ListSignals(r.Context(), p.TenantID, model.SignalFilter{
		MinTS: nowNS - int64(24*time.Hour),
		Limit: 500,
	}); sErr == nil {
		for _, sig := range sigs {
			if sig.Status != model.SignalStatusOpen && sig.Status != model.SignalStatusTriaging {
				continue
			}
			if sig.Attrs == nil || sig.Attrs["signal_origin"] != "behavioral_anomaly" {
				continue
			}
			if strings.EqualFold(sig.Attrs["baseline_scope"], b.ScopeKey) &&
				strings.EqualFold(sig.Attrs["baseline_kind"], b.Kind) &&
				sig.Attrs["baseline_value"] == b.Value {
				_ = s.coord.Meta().UpdateSignalStatus(r.Context(), p.TenantID, sig.ID, model.SignalStatusBenign)
			}
		}
	}
	s.recordAudit(r, p, "baseline.trust", "tenant_baseline", b.ScopeKey+"/"+b.Kind, "ok", nil, map[string]any{
		"scope_key": b.ScopeKey,
		"kind":      b.Kind,
		"value":     b.Value,
	})
	writeJSON(w, http.StatusOK, map[string]any{"baseline": b})
}

func (s *Server) handleListCommandMappings(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	list, err := s.coord.Meta().ListAssetMappings(r.Context(), p.TenantID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []model.AssetMapping{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"mappings": list})
}

func (s *Server) handleUpsertCommandMapping(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	var body struct {
		MatchKind       string `json:"match_kind"`
		Pattern         string `json:"pattern"`
		TargetAssetType string `json:"target_asset_type"`
		TargetAssetID   string `json:"target_asset_id"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeJSONError(w, "", err)
		return
	}
	m, err := s.coord.Meta().UpsertAssetMapping(r.Context(), model.AssetMapping{
		TenantID:        p.TenantID,
		MatchKind:       body.MatchKind,
		Pattern:         body.Pattern,
		TargetAssetType: body.TargetAssetType,
		TargetAssetID:   body.TargetAssetID,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, p, "mapping.upsert", "asset_mapping", m.ID, "ok", nil, m)
	writeJSON(w, http.StatusCreated, map[string]any{"mapping": m})
}

func (s *Server) handleDeleteCommandMapping(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := s.coord.Meta().DeleteAssetMapping(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "asset mapping not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAudit(r, p, "mapping.delete", "asset_mapping", id, "ok", nil, nil)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Graph BFS & Helper Utilities ---

func findTwoHopOrigin(target string, revAdj map[string][]string, roots map[string]bool) string {
	// Level 1 (direct 1-hop callers checked first)
	hop1List := revAdj[target]
	for _, hop1 := range hop1List {
		if roots[hop1] {
			return hop1
		}
	}
	// Level 2 (2-hop callers checked only if no 1-hop caller is internet-facing)
	for _, hop1 := range hop1List {
		for _, hop2 := range revAdj[hop1] {
			if roots[hop2] {
				return hop2
			}
		}
	}
	return ""
}

func findTwoHopDatastores(start string, fwdAdj map[string][]string, datastores map[string]bool, canonical map[string]string) ([]string, string) {
	canon := func(low string) string {
		if cn, ok := canonical[low]; ok && cn != "" {
			return cn
		}
		return low
	}
	seen := make(map[string]bool)
	var found []string
	var firstDesc string

	// Level 1: direct 1-hop datastores first (true BFS)
	hop1List := fwdAdj[start]
	for _, hop1 := range hop1List {
		if datastores[hop1] && !seen[hop1] {
			seen[hop1] = true
			name := canon(hop1)
			found = append(found, name)
			if firstDesc == "" {
				firstDesc = fmt.Sprintf("Reaches %s", name)
			}
		}
	}
	// Level 2: 2-hop datastores through intermediate non-datastore services
	for _, hop1 := range hop1List {
		if datastores[hop1] {
			continue
		}
		for _, hop2 := range fwdAdj[hop1] {
			if datastores[hop2] && !seen[hop2] {
				seen[hop2] = true
				name := canon(hop2)
				found = append(found, name)
				if firstDesc == "" {
					firstDesc = fmt.Sprintf("Reaches %s via %s", name, canon(hop1))
				}
			}
		}
	}
	sort.Strings(found)
	return found, firstDesc
}

func resolveDatastoreHintName(h engine.SpanDatastoreHint, mappings []model.AssetMapping) string {
	for _, rawHost := range []string{h.DBHost, h.ServerAddr, h.NetPeerName} {
		rawHost = strings.TrimSpace(rawHost)
		if rawHost != "" {
			host := extractHostFromEndpoint(rawHost)
			if host == "" {
				host = strings.ToLower(rawHost)
			}
			if mt, mid, ok := meta.MatchAssetMapping(mappings, model.MappingKindDBHost, host); ok && mt == model.AssetTypeDatastore && mid != "" {
				return mid
			}
		}
	}
	if h.DBName != "" {
		return h.DBName
	}
	if h.DBHost != "" {
		return h.DBHost
	}
	return h.DBSystem
}

func resolveSpanDatastoreName(sp model.SpanRecord, mappings []model.AssetMapping) string {
	if len(sp.Attrs) == 0 {
		return ""
	}
	for _, hk := range []string{"db.host", "server.address", "net.peer.name"} {
		if rawHost := strings.TrimSpace(sp.Attrs[hk]); rawHost != "" {
			host := extractHostFromEndpoint(rawHost)
			if host == "" {
				host = strings.ToLower(rawHost)
			}
			if mt, mid, ok := meta.MatchAssetMapping(mappings, model.MappingKindDBHost, host); ok && mt == model.AssetTypeDatastore && mid != "" {
				return mid
			}
		}
	}
	if ds := strings.TrimSpace(sp.Attrs["db.name"]); ds != "" {
		return ds
	}
	if ds := strings.TrimSpace(sp.Attrs["db.host"]); ds != "" {
		return ds
	}
	return strings.TrimSpace(sp.Attrs["db.system"])
}

func extractPathFromEndpoint(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = strings.TrimSpace(s[idx+1:])
	}
	if !strings.Contains(s, "://") {
		if strings.HasPrefix(s, "/") {
			if q := strings.IndexByte(s, '?'); q >= 0 {
				s = s[:q]
			}
			return strings.ToLower(s)
		}
		s = "https://" + s
	}
	if u, err := url.Parse(s); err == nil && u.Path != "" && u.Path != "/" {
		return strings.ToLower(u.Path)
	}
	return ""
}

func extractHostFromEndpoint(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = strings.TrimSpace(s[idx+1:])
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func appendUniqueStrSlice(dst []string, val string) []string {
	for _, s := range dst {
		if s == val {
			return dst
		}
	}
	return append(dst, val)
}

func firstNonEmptyAPI(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func titleCaseWord(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}
