package engine

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

type runtimeAssetKey struct {
	tenantID  string
	assetType string
	assetID   string
}

type pendingWAFKey struct {
	tenantID string
	hourTS   int64
	wafID    string
	host     string
	webACL   string
	svcHint  string
}

type pendingWAFCounts struct {
	blocked int64
	allowed int64
}

func (c *Coordinator) observeLogsForCommand(tenantID string, rows []model.LogRecord) {
	if c == nil || tenantID == "" || len(rows) == 0 {
		return
	}

	c.cmdBufMu.Lock()
	defer c.cmdBufMu.Unlock()

	for i := range rows {
		r := &rows[i]
		ts := r.Timestamp
		if ts <= 0 {
			ts = time.Now().UTC().UnixNano()
		}
		// Never treat synthetic ci_security_scan log notifications as live running containers.
		isCIScan := r.Attrs != nil && r.Attrs["activity_name"] == "ci_security_scan"

		svc := strings.TrimSpace(r.Service)
		env := attrFirst(r.Attrs, "deployment.environment", "env", "environment")
		region := attrFirst(r.Attrs, "cloud.region", "aws.region", "region")
		acct := attrFirst(r.Attrs, "cloud.account.id", "cloud.account_id", "aws.account_id")
		httpHost := normalizeHostName(attrFirst(r.Attrs, "http.host", "url.domain"))
		wafAction := strings.ToUpper(attrFirst(r.Attrs, "waf.action", "aws.waf.action", "cf.waf_action"))
		wafWebACL := attrFirst(r.Attrs, "waf.webacl", "aws.waf.webacl_id")

		if wafAction != "" {
			wafID := svc
			if wafID == "" || wafID == "ndjson" || wafID == "unknown" {
				if r.Attrs["cf.waf_action"] != "" {
					wafID = "cloudflare-edge"
				} else {
					wafID = "aws-waf"
				}
			}
			wa := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeWAF, wafID, ts)
			wa.Service = wafID
			wa.Environment = pickStr(wa.Environment, env)
			wa.Region = pickStr(wa.Region, region)
			wa.CloudAccount = pickStr(wa.CloudAccount, acct)
			wa.InternetFacing = true
			if httpHost != "" {
				appendUniqueHost(&wa.ObservedHosts, httpHost)
			}

			hourTS := time.Unix(0, ts).UTC().Truncate(time.Hour).UnixNano()
			wk := pendingWAFKey{
				tenantID: tenantID,
				hourTS:   hourTS,
				wafID:    wafID,
				host:     httpHost,
				webACL:   wafWebACL,
				svcHint:  attrFirst(r.Attrs, "target_service", "waf.target_service"),
			}
			cnt := c.pendingWAF[wk]
			if cnt == nil {
				cnt = &pendingWAFCounts{}
				c.pendingWAF[wk] = cnt
			}
			if wafAction == "BLOCK" || wafAction == "CHALLENGE" || wafAction == "MANAGED_CHALLENGE" || wafAction == "CAPTCHA" {
				cnt.blocked++
			} else {
				cnt.allowed++
			}
			continue
		}

		if svc != "" && svc != "ci-scanner" && svc != "ndjson" && svc != "unknown" {
			sa := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeService, svc, ts)
			sa.Service = svc
			sa.Environment = pickStr(sa.Environment, env)
			sa.Host = pickStr(sa.Host, r.Host)
			sa.Region = pickStr(sa.Region, region)
			sa.CloudAccount = pickStr(sa.CloudAccount, acct)
			sa.CommitSHA = pickStr(sa.CommitSHA, attrFirst(r.Attrs, "git.commit", "commit_sha", "service.commit"))
			sa.Version = pickStr(sa.Version, attrFirst(r.Attrs, "service.version", "version"))
			if httpHost != "" {
				appendUniqueHost(&sa.ObservedHosts, httpHost)
			}
			if !isCIScan {
				imgName := attrFirst(r.Attrs, "container.image.name", "image.name", "image_name")
				imgDigest := attrFirst(r.Attrs, "container.image.digest", "image.digest", "image_digest")
				sa.ImageName = pickStr(sa.ImageName, imgName)
				sa.ImageDigest = pickStr(sa.ImageDigest, imgDigest)

				ctrID := attrFirst(r.Attrs, "container.id", "aws.ecs.task.arn", "k8s.pod.name")
				if ctrID != "" || imgDigest != "" {
					if ctrID == "" {
						ctrID = svc + "@" + shortDigestID(imgDigest)
					}
					ca := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeContainer, ctrID, ts)
					ca.Service = svc
					ca.Environment = pickStr(ca.Environment, env)
					ca.Host = pickStr(ca.Host, r.Host)
					ca.Region = pickStr(ca.Region, region)
					ca.CloudAccount = pickStr(ca.CloudAccount, acct)
					ca.ContainerID = pickStr(ca.ContainerID, attrFirst(r.Attrs, "container.id", "k8s.pod.name"))
					ca.ECSTaskARN = pickStr(ca.ECSTaskARN, attrFirst(r.Attrs, "aws.ecs.task.arn"))
					ca.ImageName = pickStr(ca.ImageName, imgName)
					ca.ImageDigest = pickStr(ca.ImageDigest, imgDigest)
					ca.CommitSHA = pickStr(ca.CommitSHA, attrFirst(r.Attrs, "git.commit", "commit_sha"))
					ca.Version = pickStr(ca.Version, attrFirst(r.Attrs, "service.version", "version"))
				}

				if egress := extractOutboundDestination(r.Attrs, false); egress != "" {
					recordPendingEgress(&sa.ObservedEgress, egress, ts)
				}
				if tlsIss := attrFirst(r.Attrs, "tls.issuer", "tls.ca.issuer", "tls.cert.issuer", "tls.server.issuer"); tlsIss != "" {
					upstream := normalizeHostName(attrFirst(r.Attrs, "net.peer.name", "server.address", "dst_host", "tls.server.name", "http.host"))
					if upstream == "" {
						upstream = svc
					}
					recordPendingTLS(&sa.ObservedTLSIssuers, upstream, tlsIss, ts)
				}
			}
		}

		if h := strings.TrimSpace(r.Host); h != "" && !isCIScan {
			ha := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeHost, h, ts)
			ha.Host = h
			if svc != "" && svc != "ci-scanner" {
				ha.Service = pickStr(ha.Service, svc)
			}
			ha.Environment = pickStr(ha.Environment, env)
			ha.Region = pickStr(ha.Region, region)
		}

		if dsID := extractDatastoreID(r.Attrs); dsID != "" {
			da := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeDatastore, dsID, ts)
			da.Environment = pickStr(da.Environment, env)
			da.Region = pickStr(da.Region, region)
			da.Host = pickStr(da.Host, attrFirst(r.Attrs, "db.host", "server.address", "net.peer.name"))
		}
	}
}

func (c *Coordinator) observeSpansForCommand(tenantID string, rows []model.SpanRecord) {
	if c == nil || tenantID == "" || len(rows) == 0 {
		return
	}

	c.cmdBufMu.Lock()
	defer c.cmdBufMu.Unlock()

	for i := range rows {
		sp := &rows[i]
		ts := sp.Timestamp
		if ts <= 0 {
			ts = time.Now().UTC().UnixNano()
		}
		svc := strings.TrimSpace(sp.Service)
		env := attrFirst(sp.Attrs, "deployment.environment", "env", "environment")
		region := attrFirst(sp.Attrs, "cloud.region", "aws.region", "region")
		acct := attrFirst(sp.Attrs, "cloud.account.id", "cloud.account_id", "aws.account_id")
		httpHost := normalizeHostName(attrFirst(sp.Attrs, "http.host", "url.domain"))
		isServer := strings.EqualFold(sp.Kind, "SERVER")
		isClient := strings.EqualFold(sp.Kind, "CLIENT")

		if svc != "" {
			sa := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeService, svc, ts)
			sa.Service = svc
			sa.Environment = pickStr(sa.Environment, env)
			sa.Host = pickStr(sa.Host, sp.Host)
			sa.Region = pickStr(sa.Region, region)
			sa.CloudAccount = pickStr(sa.CloudAccount, acct)
			sa.CommitSHA = pickStr(sa.CommitSHA, attrFirst(sp.Attrs, "git.commit", "commit_sha", "service.commit"))
			sa.Version = pickStr(sa.Version, attrFirst(sp.Attrs, "service.version", "version"))
			imgName := attrFirst(sp.Attrs, "container.image.name", "image.name", "image_name")
			imgDigest := attrFirst(sp.Attrs, "container.image.digest", "image.digest", "image_digest")
			sa.ImageName = pickStr(sa.ImageName, imgName)
			sa.ImageDigest = pickStr(sa.ImageDigest, imgDigest)

			if httpHost != "" && isServer {
				appendUniqueHost(&sa.ObservedHosts, httpHost)
			}
			if isServer {
				if isPublicIP(attrFirst(sp.Attrs, "client.address", "src_ip", "net.peer.ip")) || strings.EqualFold(attrFirst(sp.Attrs, "internet_facing"), "true") {
					sa.InternetFacing = true
				}
			}

			ctrID := attrFirst(sp.Attrs, "container.id", "aws.ecs.task.arn", "k8s.pod.name")
			if ctrID != "" || imgDigest != "" {
				if ctrID == "" {
					ctrID = svc + "@" + shortDigestID(imgDigest)
				}
				ca := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeContainer, ctrID, ts)
				ca.Service = svc
				ca.Environment = pickStr(ca.Environment, env)
				ca.Host = pickStr(ca.Host, sp.Host)
				ca.Region = pickStr(ca.Region, region)
				ca.CloudAccount = pickStr(ca.CloudAccount, acct)
				ca.ContainerID = pickStr(ca.ContainerID, attrFirst(sp.Attrs, "container.id", "k8s.pod.name"))
				ca.ECSTaskARN = pickStr(ca.ECSTaskARN, attrFirst(sp.Attrs, "aws.ecs.task.arn"))
				ca.ImageName = pickStr(ca.ImageName, imgName)
				ca.ImageDigest = pickStr(ca.ImageDigest, imgDigest)
				ca.CommitSHA = pickStr(ca.CommitSHA, attrFirst(sp.Attrs, "git.commit", "commit_sha"))
				ca.Version = pickStr(ca.Version, attrFirst(sp.Attrs, "service.version", "version"))
			}

			if egress := extractOutboundDestination(sp.Attrs, isClient); egress != "" {
				recordPendingEgress(&sa.ObservedEgress, egress, ts)
			}
			if tlsIss := attrFirst(sp.Attrs, "tls.issuer", "tls.ca.issuer", "tls.cert.issuer", "tls.server.issuer"); tlsIss != "" {
				upstream := normalizeHostName(attrFirst(sp.Attrs, "net.peer.name", "server.address", "dst_host", "tls.server.name", "http.host"))
				if upstream == "" {
					upstream = svc
				}
				recordPendingTLS(&sa.ObservedTLSIssuers, upstream, tlsIss, ts)
			}
		}

		if h := strings.TrimSpace(sp.Host); h != "" {
			ha := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeHost, h, ts)
			ha.Host = h
			if svc != "" {
				ha.Service = pickStr(ha.Service, svc)
			}
			ha.Environment = pickStr(ha.Environment, env)
			ha.Region = pickStr(ha.Region, region)
		}

		if dsID := extractDatastoreID(sp.Attrs); dsID != "" {
			da := c.getOrInitPendingAssetLocked(tenantID, model.AssetTypeDatastore, dsID, ts)
			da.Environment = pickStr(da.Environment, env)
			da.Region = pickStr(da.Region, region)
			da.Host = pickStr(da.Host, attrFirst(sp.Attrs, "db.host", "server.address", "net.peer.name"))
			if dbSys := attrFirst(sp.Attrs, "db.system"); dbSys != "" {
				if da.Attrs == nil {
					da.Attrs = map[string]string{}
				}
				da.Attrs["db.system"] = dbSys
			}
		}
	}
}

// FlushCommandBuffers persists debounced in-memory runtime assets and windowed WAF counters into SQLite.
func (c *Coordinator) FlushCommandBuffers(ctx context.Context) error {
	if c == nil || c.meta == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.cmdBufMu.Lock()
	if len(c.pendingAssets) == 0 && len(c.pendingWAF) == 0 {
		c.cmdBufMu.Unlock()
		return nil
	}
	assetsSnap := make([]model.RuntimeAsset, 0, len(c.pendingAssets))
	for _, a := range c.pendingAssets {
		assetsSnap = append(assetsSnap, *a)
	}
	wafSnap := c.pendingWAF
	c.pendingAssets = make(map[runtimeAssetKey]*model.RuntimeAsset)
	c.pendingWAF = make(map[pendingWAFKey]*pendingWAFCounts)
	c.cmdBufMu.Unlock()

	if len(assetsSnap) > 0 {
		// Resolve explicit db_host mappings for discovered datastore assets before persisting.
		for i := range assetsSnap {
			a := &assetsSnap[i]
			if a.AssetType != model.AssetTypeDatastore {
				continue
			}
			for _, candidate := range []string{normalizeHostName(a.Host), normalizeHostName(a.AssetID)} {
				if candidate == "" {
					continue
				}
				if tType, tID, ok := c.meta.ResolveMappedAsset(ctx, a.TenantID, model.MappingKindDBHost, candidate); ok && tType == model.AssetTypeDatastore && tID != "" {
					a.AssetID = tID
					break
				}
			}
		}
		if err := c.meta.UpsertRuntimeAssetsBatch(ctx, assetsSnap); err != nil {
			return err
		}
	}

	if len(wafSnap) > 0 {
		// Cache active services by observed_hosts per tenant for heuristic fallback when no explicit mapping matches.
		hostHeuristic := make(map[string]map[string]string) // tenantID -> host -> service
		getHostHeuristic := func(tenantID string) map[string]string {
			if m, ok := hostHeuristic[tenantID]; ok {
				return m
			}
			m := make(map[string]string)
			if active, err := c.meta.ListActiveRuntimeAssets(ctx, tenantID, time.Now().UTC().UnixNano()); err == nil {
				for _, a := range active {
					if a.AssetType != model.AssetTypeService {
						continue
					}
					for _, h := range a.ObservedHosts {
						m[strings.ToLower(h)] = a.AssetID
					}
				}
			}
			hostHeuristic[tenantID] = m
			return m
		}

		mergedWAF := make(map[string]model.WAFHourlyStat, len(wafSnap))
		var internetFacingServices []model.RuntimeAsset

		for wk, cnt := range wafSnap {
			targetSvc := ""
			// Resolution order: (1) explicit asset_mappings waf_host / waf_webacl, (2) observed_hosts heuristic, (3) explicit svcHint or host.
			if wk.host != "" {
				if tType, tID, ok := c.meta.ResolveMappedAsset(ctx, wk.tenantID, model.MappingKindWAFHost, wk.host); ok && tType == model.AssetTypeService {
					targetSvc = tID
				}
			}
			if targetSvc == "" && wk.webACL != "" {
				if tType, tID, ok := c.meta.ResolveMappedAsset(ctx, wk.tenantID, model.MappingKindWAFWebACL, wk.webACL); ok && tType == model.AssetTypeService {
					targetSvc = tID
				}
			}
			if targetSvc == "" && wk.host != "" {
				if svc, ok := getHostHeuristic(wk.tenantID)[strings.ToLower(wk.host)]; ok {
					targetSvc = svc
				}
			}
			if targetSvc == "" {
				targetSvc = pickStr(wk.svcHint, wk.host)
			}

			key := wk.tenantID + "|" + wk.wafID + "|" + targetSvc + "|" + strconv.FormatInt(wk.hourTS, 10)
			st := mergedWAF[key]
			st.TenantID = wk.tenantID
			st.HourTS = wk.hourTS
			st.WAFID = wk.wafID
			st.Service = targetSvc
			st.BlockedCount += cnt.blocked
			st.AllowedCount += cnt.allowed
			mergedWAF[key] = st

			if targetSvc != "" && targetSvc != wk.host {
				internetFacingServices = append(internetFacingServices, model.RuntimeAsset{
					TenantID:       wk.tenantID,
					AssetType:      model.AssetTypeService,
					AssetID:        targetSvc,
					Service:        targetSvc,
					InternetFacing: true,
					LastSeenTS:     time.Now().UTC().UnixNano(),
				})
			}
		}

		deltas := make([]model.WAFHourlyStat, 0, len(mergedWAF))
		for _, v := range mergedWAF {
			deltas = append(deltas, v)
		}
		if err := c.meta.RecordWAFHourlyDeltas(ctx, deltas); err != nil {
			return err
		}
		if len(internetFacingServices) > 0 {
			_ = c.meta.UpsertRuntimeAssetsBatch(ctx, internetFacingServices)
		}
	}

	return nil
}

func (c *Coordinator) getOrInitPendingAssetLocked(tenantID, assetType, assetID string, ts int64) *model.RuntimeAsset {
	k := runtimeAssetKey{tenantID: tenantID, assetType: assetType, assetID: assetID}
	a := c.pendingAssets[k]
	if a == nil {
		a = &model.RuntimeAsset{
			TenantID:    tenantID,
			AssetType:   assetType,
			AssetID:     assetID,
			FirstSeenTS: ts,
			LastSeenTS:  ts,
		}
		c.pendingAssets[k] = a
		return a
	}
	if ts < a.FirstSeenTS || a.FirstSeenTS == 0 {
		a.FirstSeenTS = ts
	}
	if ts > a.LastSeenTS {
		a.LastSeenTS = ts
	}
	return a
}

func attrFirst(m map[string]string, keys ...string) string {
	if len(m) == 0 {
		return ""
	}
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func pickStr(preferred, fallback string) string {
	if strings.TrimSpace(preferred) != "" {
		return strings.TrimSpace(preferred)
	}
	return strings.TrimSpace(fallback)
}

func normalizeHostName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	// Strip :port for IPv4/hostnames (not bare IPv6 without brackets).
	if strings.Count(s, ":") == 1 {
		if colon := strings.IndexByte(s, ':'); colon > 0 {
			s = s[:colon]
		}
	}
	return strings.TrimSpace(s)
}

func isPublicIP(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast() && !addr.IsUnspecified()
}

func extractOutboundDestination(attrs map[string]string, isClientSpan bool) string {
	if len(attrs) == 0 {
		return ""
	}
	// Explicit egress attributes on logs or spans.
	if h := normalizeHostName(attrFirst(attrs, "dst_host", "egress.host")); h != "" {
		return h
	}
	if ip := strings.TrimSpace(attrs["dst_ip"]); isPublicIP(ip) {
		return ip
	}
	if isClientSpan {
		peer := normalizeHostName(attrFirst(attrs, "net.peer.name", "server.address"))
		if peer != "" && peer != "localhost" && !strings.HasSuffix(peer, ".local") && !strings.HasSuffix(peer, ".internal") {
			if addr, err := netip.ParseAddr(peer); err == nil {
				if isPublicIP(addr.String()) {
					return addr.String()
				}
			} else if strings.Contains(peer, ".") {
				return peer
			}
		}
	}
	return ""
}

func extractDatastoreID(attrs map[string]string) string {
	if len(attrs) == 0 {
		return ""
	}
	dbSys := strings.ToLower(strings.TrimSpace(attrs["db.system"]))
	dbName := strings.TrimSpace(attrs["db.name"])
	dbHost := normalizeHostName(attrs["db.host"])
	if dbSys == "" && dbName == "" && dbHost == "" {
		return ""
	}
	if dbName != "" {
		return dbName
	}
	if dbHost != "" {
		return dbHost
	}
	return dbSys
}

func shortDigestID(digest string) string {
	d := strings.TrimPrefix(strings.TrimSpace(digest), "sha256:")
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

func appendUniqueHost(dst *[]string, host string) {
	if host == "" || len(*dst) >= 16 {
		return
	}
	for _, existing := range *dst {
		if existing == host {
			return
		}
	}
	*dst = append(*dst, host)
}

func recordPendingEgress(dst *[]model.ObservedDestination, host string, ts int64) {
	for i := range *dst {
		if (*dst)[i].Host == host {
			if ts > (*dst)[i].LastSeenTS {
				(*dst)[i].LastSeenTS = ts
			}
			(*dst)[i].HitCount++
			return
		}
	}
	if len(*dst) < 32 {
		*dst = append(*dst, model.ObservedDestination{
			Host:        host,
			FirstSeenTS: ts,
			LastSeenTS:  ts,
			HitCount:    1,
		})
	}
}

func recordPendingTLS(dst *[]model.ObservedTLSIssuer, upstream, issuer string, ts int64) {
	for i := range *dst {
		if (*dst)[i].UpstreamHost == upstream && (*dst)[i].Issuer == issuer {
			if ts > (*dst)[i].LastSeenTS {
				(*dst)[i].LastSeenTS = ts
			}
			(*dst)[i].HitCount++
			return
		}
	}
	if len(*dst) < 16 {
		*dst = append(*dst, model.ObservedTLSIssuer{
			UpstreamHost: upstream,
			Issuer:       issuer,
			FirstSeenTS:  ts,
			LastSeenTS:   ts,
			HitCount:     1,
		})
	}
}
