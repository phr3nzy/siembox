package engine

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

const (
	maxPendingAssets = 50_000
	maxPendingWAF    = 50_000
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

type cmdExtractedAttrs struct {
	isCIScan           bool
	hasCFWAFAction     bool
	internetFacingAttr bool

	env            string
	envPrio        uint8
	region         string
	regionPrio     uint8
	acct           string
	acctPrio       uint8
	httpHost       string
	httpHostPrio   uint8
	wafAction      string
	wafActionPrio  uint8
	wafWebACL      string
	wafWebACLPrio  uint8
	svcHint        string
	svcHintPrio    uint8
	commitSHA      string
	commitPrio     uint8
	ctrCommitSHA   string
	ctrCommitPrio  uint8
	version        string
	versionPrio    uint8
	imgName        string
	imgNamePrio    uint8
	imgDigest      string
	imgDigestPrio  uint8
	ctrID          string
	ctrIDPrio      uint8
	containerID    string
	containerPrio  uint8
	ecsTaskARN     string
	dstHost        string
	dstHostPrio    uint8
	dstIP          string
	peerHost       string
	peerHostPrio   uint8
	tlsIssuer      string
	tlsIssuerPrio  uint8
	upstream       string
	upstreamPrio   uint8
	dbSys          string
	dbName         string
	dbHost         string
	dsHost         string
	dsHostPrio     uint8
	clientIP       string
	clientIPPrio   uint8
}

func trimFast(s string) string {
	if s == "" {
		return ""
	}
	if s[0] > ' ' && s[len(s)-1] > ' ' {
		return s
	}
	return strings.TrimSpace(s)
}

func extractCommandAttrs(attrs map[string]string, isSpan bool) cmdExtractedAttrs {
	var out cmdExtractedAttrs
	if len(attrs) == 0 {
		return out
	}
	for k, raw := range attrs {
		switch k {
		case "activity_name":
			if raw == "ci_security_scan" {
				out.isCIScan = true
			}
		case "deployment.environment":
			if tv := trimFast(raw); tv != "" {
				out.env, out.envPrio = tv, 1
			}
		case "env":
			if out.envPrio == 0 || out.envPrio > 2 {
				if tv := trimFast(raw); tv != "" {
					out.env, out.envPrio = tv, 2
				}
			}
		case "environment":
			if out.envPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.env, out.envPrio = tv, 3
				}
			}
		case "cloud.region":
			if tv := trimFast(raw); tv != "" {
				out.region, out.regionPrio = tv, 1
			}
		case "aws.region":
			if out.regionPrio == 0 || out.regionPrio > 2 {
				if tv := trimFast(raw); tv != "" {
					out.region, out.regionPrio = tv, 2
				}
			}
		case "region":
			if out.regionPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.region, out.regionPrio = tv, 3
				}
			}
		case "cloud.account.id":
			if tv := trimFast(raw); tv != "" {
				out.acct, out.acctPrio = tv, 1
			}
		case "cloud.account_id":
			if out.acctPrio == 0 || out.acctPrio > 2 {
				if tv := trimFast(raw); tv != "" {
					out.acct, out.acctPrio = tv, 2
				}
			}
		case "aws.account_id":
			if out.acctPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.acct, out.acctPrio = tv, 3
				}
			}
		case "http.host":
			if tv := trimFast(raw); tv != "" {
				out.httpHost, out.httpHostPrio = tv, 1
				if out.upstreamPrio == 0 {
					out.upstream, out.upstreamPrio = tv, 5
				}
			}
		case "url.domain":
			if out.httpHostPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.httpHost, out.httpHostPrio = tv, 2
				}
			}
		case "waf.action":
			if tv := trimFast(raw); tv != "" {
				out.wafAction, out.wafActionPrio = tv, 1
			}
		case "aws.waf.action":
			if out.wafActionPrio == 0 || out.wafActionPrio > 2 {
				if tv := trimFast(raw); tv != "" {
					out.wafAction, out.wafActionPrio = tv, 2
				}
			}
		case "cf.waf_action":
			if raw != "" {
				out.hasCFWAFAction = true
			}
			if out.wafActionPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.wafAction, out.wafActionPrio = tv, 3
				}
			}
		case "waf.webacl":
			if tv := trimFast(raw); tv != "" {
				out.wafWebACL, out.wafWebACLPrio = tv, 1
			}
		case "aws.waf.webacl_id":
			if out.wafWebACLPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.wafWebACL, out.wafWebACLPrio = tv, 2
				}
			}
		case "target_service":
			if tv := trimFast(raw); tv != "" {
				out.svcHint, out.svcHintPrio = tv, 1
			}
		case "waf.target_service":
			if out.svcHintPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.svcHint, out.svcHintPrio = tv, 2
				}
			}
		case "git.commit":
			if tv := trimFast(raw); tv != "" {
				out.commitSHA, out.commitPrio = tv, 1
				out.ctrCommitSHA, out.ctrCommitPrio = tv, 1
			}
		case "commit_sha":
			if tv := trimFast(raw); tv != "" {
				if out.commitPrio == 0 || out.commitPrio > 2 {
					out.commitSHA, out.commitPrio = tv, 2
				}
				if out.ctrCommitPrio == 0 {
					out.ctrCommitSHA, out.ctrCommitPrio = tv, 2
				}
			}
		case "service.commit":
			if out.commitPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.commitSHA, out.commitPrio = tv, 3
				}
			}
		case "service.version":
			if tv := trimFast(raw); tv != "" {
				out.version, out.versionPrio = tv, 1
			}
		case "version":
			if out.versionPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.version, out.versionPrio = tv, 2
				}
			}
		case "container.image.name":
			if tv := trimFast(raw); tv != "" {
				out.imgName, out.imgNamePrio = tv, 1
			}
		case "image.name":
			if out.imgNamePrio == 0 || out.imgNamePrio > 2 {
				if tv := trimFast(raw); tv != "" {
					out.imgName, out.imgNamePrio = tv, 2
				}
			}
		case "image_name":
			if out.imgNamePrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.imgName, out.imgNamePrio = tv, 3
				}
			}
		case "container.image.digest":
			if tv := trimFast(raw); tv != "" {
				out.imgDigest, out.imgDigestPrio = tv, 1
			}
		case "image.digest":
			if out.imgDigestPrio == 0 || out.imgDigestPrio > 2 {
				if tv := trimFast(raw); tv != "" {
					out.imgDigest, out.imgDigestPrio = tv, 2
				}
			}
		case "image_digest":
			if out.imgDigestPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.imgDigest, out.imgDigestPrio = tv, 3
				}
			}
		case "container.id":
			if tv := trimFast(raw); tv != "" {
				out.ctrID, out.ctrIDPrio = tv, 1
				out.containerID, out.containerPrio = tv, 1
			}
		case "aws.ecs.task.arn":
			if tv := trimFast(raw); tv != "" {
				out.ecsTaskARN = tv
				if out.ctrIDPrio == 0 || out.ctrIDPrio > 2 {
					out.ctrID, out.ctrIDPrio = tv, 2
				}
			}
		case "k8s.pod.name":
			if tv := trimFast(raw); tv != "" {
				if out.ctrIDPrio == 0 {
					out.ctrID, out.ctrIDPrio = tv, 3
				}
				if out.containerPrio == 0 {
					out.containerID, out.containerPrio = tv, 2
				}
			}
		case "dst_host":
			if tv := trimFast(raw); tv != "" {
				out.dstHost, out.dstHostPrio = tv, 1
				if out.upstreamPrio == 0 || out.upstreamPrio > 3 {
					out.upstream, out.upstreamPrio = tv, 3
				}
			}
		case "egress.host":
			if out.dstHostPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.dstHost, out.dstHostPrio = tv, 2
				}
			}
		case "dst_ip":
			out.dstIP = trimFast(raw)
		case "net.peer.name":
			if tv := trimFast(raw); tv != "" {
				out.peerHost, out.peerHostPrio = tv, 1
				out.upstream, out.upstreamPrio = tv, 1
				if out.dsHostPrio == 0 {
					out.dsHost, out.dsHostPrio = tv, 3
				}
			}
		case "server.address":
			if tv := trimFast(raw); tv != "" {
				if out.peerHostPrio == 0 {
					out.peerHost, out.peerHostPrio = tv, 2
				}
				if out.upstreamPrio == 0 || out.upstreamPrio > 2 {
					out.upstream, out.upstreamPrio = tv, 2
				}
				if out.dsHostPrio == 0 || out.dsHostPrio > 2 {
					out.dsHost, out.dsHostPrio = tv, 2
				}
			}
		case "tls.issuer":
			if tv := trimFast(raw); tv != "" {
				out.tlsIssuer, out.tlsIssuerPrio = tv, 1
			}
		case "tls.ca.issuer":
			if out.tlsIssuerPrio == 0 || out.tlsIssuerPrio > 2 {
				if tv := trimFast(raw); tv != "" {
					out.tlsIssuer, out.tlsIssuerPrio = tv, 2
				}
			}
		case "tls.cert.issuer":
			if out.tlsIssuerPrio == 0 || out.tlsIssuerPrio > 3 {
				if tv := trimFast(raw); tv != "" {
					out.tlsIssuer, out.tlsIssuerPrio = tv, 3
				}
			}
		case "tls.server.issuer":
			if out.tlsIssuerPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.tlsIssuer, out.tlsIssuerPrio = tv, 4
				}
			}
		case "tls.server.name":
			if out.upstreamPrio == 0 || out.upstreamPrio > 4 {
				if tv := trimFast(raw); tv != "" {
					out.upstream, out.upstreamPrio = tv, 4
				}
			}
		case "db.system":
			out.dbSys = trimFast(raw)
		case "db.name":
			out.dbName = trimFast(raw)
		case "db.host":
			if tv := trimFast(raw); tv != "" {
				out.dbHost = normalizeHostName(tv)
				out.dsHost, out.dsHostPrio = tv, 1
			}
		case "client.address":
			if isSpan {
				if tv := trimFast(raw); tv != "" {
					out.clientIP, out.clientIPPrio = tv, 1
				}
			}
		case "src_ip":
			if isSpan && (out.clientIPPrio == 0 || out.clientIPPrio > 2) {
				if tv := trimFast(raw); tv != "" {
					out.clientIP, out.clientIPPrio = tv, 2
				}
			}
		case "net.peer.ip":
			if isSpan && out.clientIPPrio == 0 {
				if tv := trimFast(raw); tv != "" {
					out.clientIP, out.clientIPPrio = tv, 3
				}
			}
		case "internet_facing":
			if isSpan && strings.EqualFold(trimFast(raw), "true") {
				out.internetFacingAttr = true
			}
		}
	}
	return out
}

func (e *cmdExtractedAttrs) outboundDestination(isClientSpan bool) string {
	if e.dstHost != "" {
		if h := normalizeHostName(e.dstHost); h != "" {
			return h
		}
	}
	if e.dstIP != "" && isPublicIP(e.dstIP) {
		return e.dstIP
	}
	if isClientSpan && e.peerHost != "" {
		peer := normalizeHostName(e.peerHost)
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

func (e *cmdExtractedAttrs) datastoreID() string {
	dbSysLower := strings.ToLower(e.dbSys)
	if dbSysLower == "" && e.dbName == "" && e.dbHost == "" {
		return ""
	}
	if e.dbName != "" {
		return e.dbName
	}
	if e.dbHost != "" {
		return e.dbHost
	}
	return dbSysLower
}

type localAssetBatch struct {
	inline [4]model.RuntimeAsset
	n      int
	extra  []model.RuntimeAsset
}

func (b *localAssetBatch) getOrInit(tenantID, assetType, assetID string, ts int64) *model.RuntimeAsset {
	for i := 0; i < b.n; i++ {
		if b.inline[i].AssetType == assetType && b.inline[i].AssetID == assetID {
			a := &b.inline[i]
			if ts < a.FirstSeenTS || a.FirstSeenTS == 0 {
				a.FirstSeenTS = ts
			}
			if ts > a.LastSeenTS {
				a.LastSeenTS = ts
			}
			return a
		}
	}
	for i := range b.extra {
		if b.extra[i].AssetType == assetType && b.extra[i].AssetID == assetID {
			a := &b.extra[i]
			if ts < a.FirstSeenTS || a.FirstSeenTS == 0 {
				a.FirstSeenTS = ts
			}
			if ts > a.LastSeenTS {
				a.LastSeenTS = ts
			}
			return a
		}
	}
	item := model.RuntimeAsset{
		TenantID:    tenantID,
		AssetType:   assetType,
		AssetID:     assetID,
		FirstSeenTS: ts,
		LastSeenTS:  ts,
	}
	if b.n < len(b.inline) {
		b.inline[b.n] = item
		idx := b.n
		b.n++
		return &b.inline[idx]
	}
	b.extra = append(b.extra, item)
	return &b.extra[len(b.extra)-1]
}

func (c *Coordinator) flushLocalAssetsAndWAFLocked(tenantID string, assets *localAssetBatch, wafs map[pendingWAFKey]pendingWAFCounts) {
	c.cmdBufMu.Lock()
	defer c.cmdBufMu.Unlock()

	mergeAsset := func(src *model.RuntimeAsset) {
		dst := c.getOrInitPendingAssetLocked(tenantID, src.AssetType, src.AssetID, src.FirstSeenTS)
		if dst == nil {
			return
		}
		if src.LastSeenTS > dst.LastSeenTS {
			dst.LastSeenTS = src.LastSeenTS
		}
		if src.FirstSeenTS > 0 && (dst.FirstSeenTS == 0 || src.FirstSeenTS < dst.FirstSeenTS) {
			dst.FirstSeenTS = src.FirstSeenTS
		}
		if dst.Service == "" && src.Service != "" {
			dst.Service = src.Service
		}
		if dst.Environment == "" && src.Environment != "" {
			dst.Environment = src.Environment
		}
		if dst.Host == "" && src.Host != "" {
			dst.Host = src.Host
		}
		if dst.Region == "" && src.Region != "" {
			dst.Region = src.Region
		}
		if dst.CloudAccount == "" && src.CloudAccount != "" {
			dst.CloudAccount = src.CloudAccount
		}
		if dst.CommitSHA == "" && src.CommitSHA != "" {
			dst.CommitSHA = src.CommitSHA
		}
		if dst.Version == "" && src.Version != "" {
			dst.Version = src.Version
		}
		if dst.ImageName == "" && src.ImageName != "" {
			dst.ImageName = src.ImageName
		}
		if dst.ImageDigest == "" && src.ImageDigest != "" {
			dst.ImageDigest = src.ImageDigest
		}
		if dst.ContainerID == "" && src.ContainerID != "" {
			dst.ContainerID = src.ContainerID
		}
		if dst.ECSTaskARN == "" && src.ECSTaskARN != "" {
			dst.ECSTaskARN = src.ECSTaskARN
		}
		if src.InternetFacing {
			dst.InternetFacing = true
		}
		for _, h := range src.ObservedHosts {
			appendUniqueHost(&dst.ObservedHosts, h)
		}
		for _, eg := range src.ObservedEgress {
			mergePendingEgress(&dst.ObservedEgress, eg)
		}
		for _, tl := range src.ObservedTLSIssuers {
			mergePendingTLS(&dst.ObservedTLSIssuers, tl)
		}
		if len(src.Attrs) > 0 {
			if dst.Attrs == nil {
				dst.Attrs = make(map[string]string, len(src.Attrs))
			}
			for k, v := range src.Attrs {
				dst.Attrs[k] = v
			}
		}
	}

	for i := 0; i < assets.n; i++ {
		mergeAsset(&assets.inline[i])
	}
	for i := range assets.extra {
		mergeAsset(&assets.extra[i])
	}
	for wk, delta := range wafs {
		cnt := c.pendingWAF[wk]
		if cnt == nil {
			if len(c.pendingWAF) >= maxPendingWAF {
				continue
			}
			cnt = &pendingWAFCounts{}
			c.pendingWAF[wk] = cnt
		}
		cnt.blocked += delta.blocked
		cnt.allowed += delta.allowed
	}
}

func (c *Coordinator) observeLogsForCommand(tenantID string, rows []model.LogRecord) {
	if c == nil || tenantID == "" || len(rows) == 0 {
		return
	}

	var (
		fallbackNow int64
		localAssets localAssetBatch
		localWAF    map[pendingWAFKey]pendingWAFCounts
		lastSvc     string
		lastSA      *model.RuntimeAsset
		lastHost    string
		lastHA      *model.RuntimeAsset
	)

	for i := range rows {
		r := &rows[i]
		ts := r.Timestamp
		if ts <= 0 {
			if fallbackNow == 0 {
				fallbackNow = time.Now().UTC().UnixNano()
			}
			ts = fallbackNow
		}

		ext := extractCommandAttrs(r.Attrs, false)
		svc := trimFast(r.Service)
		httpHost := ""
		if ext.httpHost != "" {
			httpHost = normalizeHostName(ext.httpHost)
		}
		wafAction := ""
		if ext.wafAction != "" {
			wafAction = strings.ToUpper(ext.wafAction)
		}

		if wafAction != "" {
			wafID := svc
			if wafID == "" || wafID == "ndjson" || wafID == "unknown" {
				if ext.hasCFWAFAction {
					wafID = "cloudflare-edge"
				} else {
					wafID = "aws-waf"
				}
			}
			wa := localAssets.getOrInit(tenantID, model.AssetTypeWAF, wafID, ts)
			wa.Service = wafID
			if wa.Environment == "" && ext.env != "" {
				wa.Environment = ext.env
			}
			if wa.Region == "" && ext.region != "" {
				wa.Region = ext.region
			}
			if wa.CloudAccount == "" && ext.acct != "" {
				wa.CloudAccount = ext.acct
			}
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
				webACL:   ext.wafWebACL,
				svcHint:  ext.svcHint,
			}
			if localWAF == nil {
				localWAF = make(map[pendingWAFKey]pendingWAFCounts, 4)
			}
			cnt := localWAF[wk]
			if wafAction == "BLOCK" || wafAction == "CHALLENGE" || wafAction == "MANAGED_CHALLENGE" || wafAction == "CAPTCHA" {
				cnt.blocked++
			} else {
				cnt.allowed++
			}
			localWAF[wk] = cnt
			continue
		}

		if svc != "" && svc != "ci-scanner" && svc != "ndjson" && svc != "unknown" {
			var sa *model.RuntimeAsset
			if lastSA != nil && svc == lastSvc {
				sa = lastSA
				if ts < sa.FirstSeenTS || sa.FirstSeenTS == 0 {
					sa.FirstSeenTS = ts
				}
				if ts > sa.LastSeenTS {
					sa.LastSeenTS = ts
				}
			} else {
				sa = localAssets.getOrInit(tenantID, model.AssetTypeService, svc, ts)
				sa.Service = svc
				lastSvc = svc
				lastSA = sa
			}
			if sa.Environment == "" && ext.env != "" {
				sa.Environment = ext.env
			}
			if sa.Host == "" && r.Host != "" {
				if th := trimFast(r.Host); th != "" {
					sa.Host = th
				}
			}
			if sa.Region == "" && ext.region != "" {
				sa.Region = ext.region
			}
			if sa.CloudAccount == "" && ext.acct != "" {
				sa.CloudAccount = ext.acct
			}
			if sa.CommitSHA == "" && ext.commitSHA != "" {
				sa.CommitSHA = ext.commitSHA
			}
			if sa.Version == "" && ext.version != "" {
				sa.Version = ext.version
			}
			if httpHost != "" {
				appendUniqueHost(&sa.ObservedHosts, httpHost)
			}
			if !ext.isCIScan {
				if sa.ImageName == "" && ext.imgName != "" {
					sa.ImageName = ext.imgName
				}
				if sa.ImageDigest == "" && ext.imgDigest != "" {
					sa.ImageDigest = ext.imgDigest
				}

				ctrID := ext.ctrID
				if ctrID != "" || ext.imgDigest != "" {
					if ctrID == "" {
						ctrID = svc + "@" + shortDigestID(ext.imgDigest)
					}
					ca := localAssets.getOrInit(tenantID, model.AssetTypeContainer, ctrID, ts)
					ca.Service = svc
					if ca.Environment == "" && ext.env != "" {
						ca.Environment = ext.env
					}
					if ca.Host == "" && r.Host != "" {
						if th := trimFast(r.Host); th != "" {
							ca.Host = th
						}
					}
					if ca.Region == "" && ext.region != "" {
						ca.Region = ext.region
					}
					if ca.CloudAccount == "" && ext.acct != "" {
						ca.CloudAccount = ext.acct
					}
					if ca.ContainerID == "" && ext.containerID != "" {
						ca.ContainerID = ext.containerID
					}
					if ca.ECSTaskARN == "" && ext.ecsTaskARN != "" {
						ca.ECSTaskARN = ext.ecsTaskARN
					}
					if ca.ImageName == "" && ext.imgName != "" {
						ca.ImageName = ext.imgName
					}
					if ca.ImageDigest == "" && ext.imgDigest != "" {
						ca.ImageDigest = ext.imgDigest
					}
					if ca.CommitSHA == "" && ext.ctrCommitSHA != "" {
						ca.CommitSHA = ext.ctrCommitSHA
					}
					if ca.Version == "" && ext.version != "" {
						ca.Version = ext.version
					}
				}

				if ext.dstHost != "" || ext.dstIP != "" {
					if egress := ext.outboundDestination(false); egress != "" {
						recordPendingEgress(&sa.ObservedEgress, egress, ts)
					}
				}
				if ext.tlsIssuer != "" {
					upstream := normalizeHostName(ext.upstream)
					if upstream == "" {
						upstream = svc
					}
					recordPendingTLS(&sa.ObservedTLSIssuers, upstream, ext.tlsIssuer, ts)
				}
			}
		}

		if h := trimFast(r.Host); h != "" && !ext.isCIScan {
			var ha *model.RuntimeAsset
			if lastHA != nil && h == lastHost {
				ha = lastHA
				if ts < ha.FirstSeenTS || ha.FirstSeenTS == 0 {
					ha.FirstSeenTS = ts
				}
				if ts > ha.LastSeenTS {
					ha.LastSeenTS = ts
				}
			} else {
				ha = localAssets.getOrInit(tenantID, model.AssetTypeHost, h, ts)
				ha.Host = h
				lastHost = h
				lastHA = ha
			}
			if ha.Service == "" && svc != "" && svc != "ci-scanner" {
				ha.Service = svc
			}
			if ha.Environment == "" && ext.env != "" {
				ha.Environment = ext.env
			}
			if ha.Region == "" && ext.region != "" {
				ha.Region = ext.region
			}
		}

		if ext.dbSys != "" || ext.dbName != "" || ext.dbHost != "" {
			if dsID := ext.datastoreID(); dsID != "" {
				da := localAssets.getOrInit(tenantID, model.AssetTypeDatastore, dsID, ts)
				if da.Environment == "" && ext.env != "" {
					da.Environment = ext.env
				}
				if da.Region == "" && ext.region != "" {
					da.Region = ext.region
				}
				if da.Host == "" && ext.dsHost != "" {
					da.Host = ext.dsHost
				}
			}
		}
	}

	if localAssets.n > 0 || len(localWAF) > 0 {
		c.flushLocalAssetsAndWAFLocked(tenantID, &localAssets, localWAF)
	}
}

func (c *Coordinator) observeSpansForCommand(tenantID string, rows []model.SpanRecord) {
	if c == nil || tenantID == "" || len(rows) == 0 {
		return
	}

	var (
		fallbackNow int64
		localAssets localAssetBatch
		lastSvc     string
		lastSA      *model.RuntimeAsset
		lastHost    string
		lastHA      *model.RuntimeAsset
	)

	for i := range rows {
		sp := &rows[i]
		ts := sp.Timestamp
		if ts <= 0 {
			if fallbackNow == 0 {
				fallbackNow = time.Now().UTC().UnixNano()
			}
			ts = fallbackNow
		}

		ext := extractCommandAttrs(sp.Attrs, true)
		svc := trimFast(sp.Service)
		httpHost := ""
		if ext.httpHost != "" {
			httpHost = normalizeHostName(ext.httpHost)
		}
		isServer := strings.EqualFold(sp.Kind, "SERVER")
		isClient := strings.EqualFold(sp.Kind, "CLIENT")

		if svc != "" {
			var sa *model.RuntimeAsset
			if lastSA != nil && svc == lastSvc {
				sa = lastSA
				if ts < sa.FirstSeenTS || sa.FirstSeenTS == 0 {
					sa.FirstSeenTS = ts
				}
				if ts > sa.LastSeenTS {
					sa.LastSeenTS = ts
				}
			} else {
				sa = localAssets.getOrInit(tenantID, model.AssetTypeService, svc, ts)
				sa.Service = svc
				lastSvc = svc
				lastSA = sa
			}
			if sa.Environment == "" && ext.env != "" {
				sa.Environment = ext.env
			}
			if sa.Host == "" && sp.Host != "" {
				if th := trimFast(sp.Host); th != "" {
					sa.Host = th
				}
			}
			if sa.Region == "" && ext.region != "" {
				sa.Region = ext.region
			}
			if sa.CloudAccount == "" && ext.acct != "" {
				sa.CloudAccount = ext.acct
			}
			if sa.CommitSHA == "" && ext.commitSHA != "" {
				sa.CommitSHA = ext.commitSHA
			}
			if sa.Version == "" && ext.version != "" {
				sa.Version = ext.version
			}
			if sa.ImageName == "" && ext.imgName != "" {
				sa.ImageName = ext.imgName
			}
			if sa.ImageDigest == "" && ext.imgDigest != "" {
				sa.ImageDigest = ext.imgDigest
			}

			if httpHost != "" && isServer {
				appendUniqueHost(&sa.ObservedHosts, httpHost)
			}
			if isServer && !sa.InternetFacing {
				if (ext.clientIP != "" && isPublicIP(ext.clientIP)) || ext.internetFacingAttr {
					sa.InternetFacing = true
				}
			}

			ctrID := ext.ctrID
			if ctrID != "" || ext.imgDigest != "" {
				if ctrID == "" {
					ctrID = svc + "@" + shortDigestID(ext.imgDigest)
				}
				ca := localAssets.getOrInit(tenantID, model.AssetTypeContainer, ctrID, ts)
				ca.Service = svc
				if ca.Environment == "" && ext.env != "" {
					ca.Environment = ext.env
				}
				if ca.Host == "" && sp.Host != "" {
					if th := trimFast(sp.Host); th != "" {
						ca.Host = th
					}
				}
				if ca.Region == "" && ext.region != "" {
					ca.Region = ext.region
				}
				if ca.CloudAccount == "" && ext.acct != "" {
					ca.CloudAccount = ext.acct
				}
				if ca.ContainerID == "" && ext.containerID != "" {
					ca.ContainerID = ext.containerID
				}
				if ca.ECSTaskARN == "" && ext.ecsTaskARN != "" {
					ca.ECSTaskARN = ext.ecsTaskARN
				}
				if ca.ImageName == "" && ext.imgName != "" {
					ca.ImageName = ext.imgName
				}
				if ca.ImageDigest == "" && ext.imgDigest != "" {
					ca.ImageDigest = ext.imgDigest
				}
				if ca.CommitSHA == "" && ext.ctrCommitSHA != "" {
					ca.CommitSHA = ext.ctrCommitSHA
				}
				if ca.Version == "" && ext.version != "" {
					ca.Version = ext.version
				}
			}

			if ext.dstHost != "" || ext.dstIP != "" || (isClient && ext.peerHost != "") {
				if egress := ext.outboundDestination(isClient); egress != "" {
					recordPendingEgress(&sa.ObservedEgress, egress, ts)
				}
			}
			if ext.tlsIssuer != "" {
				upstream := normalizeHostName(ext.upstream)
				if upstream == "" {
					upstream = svc
				}
				recordPendingTLS(&sa.ObservedTLSIssuers, upstream, ext.tlsIssuer, ts)
			}
		}

		if h := trimFast(sp.Host); h != "" {
			var ha *model.RuntimeAsset
			if lastHA != nil && h == lastHost {
				ha = lastHA
				if ts < ha.FirstSeenTS || ha.FirstSeenTS == 0 {
					ha.FirstSeenTS = ts
				}
				if ts > ha.LastSeenTS {
					ha.LastSeenTS = ts
				}
			} else {
				ha = localAssets.getOrInit(tenantID, model.AssetTypeHost, h, ts)
				ha.Host = h
				lastHost = h
				lastHA = ha
			}
			if ha.Service == "" && svc != "" {
				ha.Service = svc
			}
			if ha.Environment == "" && ext.env != "" {
				ha.Environment = ext.env
			}
			if ha.Region == "" && ext.region != "" {
				ha.Region = ext.region
			}
		}

		if ext.dbSys != "" || ext.dbName != "" || ext.dbHost != "" {
			if dsID := ext.datastoreID(); dsID != "" {
				da := localAssets.getOrInit(tenantID, model.AssetTypeDatastore, dsID, ts)
				if da.Environment == "" && ext.env != "" {
					da.Environment = ext.env
				}
				if da.Region == "" && ext.region != "" {
					da.Region = ext.region
				}
				if da.Host == "" && ext.dsHost != "" {
					da.Host = ext.dsHost
				}
				if ext.dbSys != "" {
					if da.Attrs == nil {
						da.Attrs = map[string]string{}
					}
					da.Attrs["db.system"] = ext.dbSys
				}
			}
		}
	}

	if localAssets.n > 0 {
		c.flushLocalAssetsAndWAFLocked(tenantID, &localAssets, nil)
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
		if len(c.pendingAssets) >= maxPendingAssets {
			return nil
		}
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

func mergePendingEgress(dst *[]model.ObservedDestination, eg model.ObservedDestination) {
	for i := range *dst {
		if (*dst)[i].Host == eg.Host {
			if eg.FirstSeenTS > 0 && ((*dst)[i].FirstSeenTS == 0 || eg.FirstSeenTS < (*dst)[i].FirstSeenTS) {
				(*dst)[i].FirstSeenTS = eg.FirstSeenTS
			}
			if eg.LastSeenTS > (*dst)[i].LastSeenTS {
				(*dst)[i].LastSeenTS = eg.LastSeenTS
			}
			(*dst)[i].HitCount += eg.HitCount
			return
		}
	}
	if len(*dst) < 32 {
		*dst = append(*dst, eg)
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

func mergePendingTLS(dst *[]model.ObservedTLSIssuer, tl model.ObservedTLSIssuer) {
	for i := range *dst {
		if (*dst)[i].UpstreamHost == tl.UpstreamHost && (*dst)[i].Issuer == tl.Issuer {
			if tl.FirstSeenTS > 0 && ((*dst)[i].FirstSeenTS == 0 || tl.FirstSeenTS < (*dst)[i].FirstSeenTS) {
				(*dst)[i].FirstSeenTS = tl.FirstSeenTS
			}
			if tl.LastSeenTS > (*dst)[i].LastSeenTS {
				(*dst)[i].LastSeenTS = tl.LastSeenTS
			}
			(*dst)[i].HitCount += tl.HitCount
			return
		}
	}
	if len(*dst) < 16 {
		*dst = append(*dst, tl)
	}
}
