package ingest

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
)

// LogContext carries mutable log fields and flattened attributes through a LogNormalizer pipeline.
type LogContext struct {
	Attrs          map[string]string
	Service        *string
	Host           *string
	Body           *string
	SeverityRaw    *string
	TraceID        *string
	SpanID         *string
	SynthesizeBody bool
}

func (c *LogContext) setIfMissing(dstKey, val string) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	if strings.TrimSpace(c.Attrs[dstKey]) == "" {
		c.Attrs[dstKey] = val
	}
}

func (c *LogContext) isDefaultService() bool {
	if c.Service == nil {
		return true
	}
	s := strings.TrimSpace(*c.Service)
	return s == "" || s == "unknown" || s == "ndjson" || s == "hec" || s == "syslog"
}

func (c *LogContext) setDefaultService(svc string) {
	if c.Service != nil && c.isDefaultService() && strings.TrimSpace(svc) != "" {
		*c.Service = strings.TrimSpace(svc)
	}
}

func (c *LogContext) setDefaultHost(host string) {
	if c.Host != nil && strings.TrimSpace(*c.Host) == "" && strings.TrimSpace(host) != "" {
		*c.Host = strings.TrimSpace(host)
	}
}

func (c *LogContext) setDefaultSeverity(sev string) {
	if c.SeverityRaw != nil && strings.TrimSpace(*c.SeverityRaw) == "" && strings.TrimSpace(sev) != "" {
		*c.SeverityRaw = strings.TrimSpace(sev)
	}
}

func (c *LogContext) setDefaultBody(body string) {
	if c.SynthesizeBody && c.Body != nil && strings.TrimSpace(*c.Body) == "" && strings.TrimSpace(body) != "" {
		*c.Body = strings.TrimSpace(body)
	}
}

// LogNormalizer inspects a LogContext and promotes vendor/cloud-specific fields into canonical keys.
// A normalizer returns true when it matched the event source.
type LogNormalizer interface {
	Name() string
	Normalize(ctx *LogContext) bool
}

var (
	builtinLogNormalizers = []LogNormalizer{
		genericStructuredNormalizer{},
		ocsfLogNormalizer{},
		cloudflareLogpushNormalizer{},
		awsWAFNormalizer{},
		awsCloudTrailNormalizer{},
		awsGuardDutyNormalizer{},
		awsVPCFlowNormalizer{},
		awsEventBridgeECSNormalizer{},
		azureActivityAndEntraNormalizer{},
		gcpCloudAuditAndSecurityNormalizer{},
		kubernetesAuditNormalizer{},
		saasAndIdentityNormalizer{},
		securityTelemetryNormalizer{},
		cloudLogGroupFallbackNormalizer{},
	}
	customLogMappers atomic.Pointer[[]LogNormalizer]
)

// SetCustomLogMappers atomically installs user-configured YAML log normalizers.
func SetCustomLogMappers(mappers []LogNormalizer) {
	cp := make([]LogNormalizer, len(mappers))
	copy(cp, mappers)
	customLogMappers.Store(&cp)
}

func stripIPv6MappedPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	return strings.TrimPrefix(s, "::ffff:")
}

func firstCSVToken(raw string) string {
	s := strings.TrimSpace(raw)
	if comma := strings.IndexByte(s, ','); comma >= 0 {
		s = strings.TrimSpace(s[:comma])
	}
	return stripIPv6MappedPrefix(s)
}

func parseECSStatusCode(raw string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(raw))
	return n
}

// --- 1. Generic Structured / HTTP / Audit / ECS Normalizer ---

type genericStructuredNormalizer struct{}

func (genericStructuredNormalizer) Name() string { return "generic_structured" }

func (genericStructuredNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if ctx.TraceID != nil && *ctx.TraceID == "" {
		*ctx.TraceID = firstAttr(attrs, "trace_id", "traceId", "trace.id")
	}
	if ctx.SpanID != nil && *ctx.SpanID == "" {
		*ctx.SpanID = firstAttr(attrs, "span_id", "spanId", "span.id")
	}
	if ctx.SeverityRaw != nil && *ctx.SeverityRaw == "" {
		*ctx.SeverityRaw = firstAttr(attrs, "severity", "level", "lvl", "priority", "log.level")
	}
	if ctx.Host != nil && *ctx.Host == "" {
		*ctx.Host = firstAttr(attrs, "host", "host.name", "hostname", "host.hostname")
	}
	if ctx.Service != nil && ctx.isDefaultService() {
		if svc := firstAttr(attrs, "service.name", "service", "app"); svc != "" {
			*ctx.Service = svc
		}
	}

	// Generic audit & correlation fields (camelCase -> canonical snake_case)
	ctx.setIfMissing("activity_name", firstAttr(attrs, "activityName", "event.action"))
	ctx.setIfMissing("event.category", firstAttr(attrs, "eventCategory", "event.category"))
	ctx.setIfMissing("event.outcome", firstAttr(attrs, "eventOutcome", "event.outcome"))
	ctx.setIfMissing("actor_id", firstAttr(attrs, "actorId", "user.id"))
	ctx.setIfMissing("correlation_id", firstAttr(attrs, "correlationId", "req.id", "request_id", "requestId"))

	// Generic Node/Go/Python/Java structured HTTP access/error objects (req/res/err)
	ctx.setIfMissing("http.method", firstAttr(attrs, "req.method", "http.request.method", "request.method", "method"))
	ctx.setIfMissing("http.target", firstAttr(attrs, "req.url", "url.path", "url.original", "request.uri", "uri", "path"))
	ctx.setIfMissing("http.host", firstAttr(attrs, "req.headers.host", "http.host", "host.domain"))
	ctx.setIfMissing("http.user_agent", firstAttr(attrs, "req.headers.user-agent", "user_agent.original", "http.user_agent", "user_agent"))
	ctx.setIfMissing("http.status_code", firstAttr(attrs, "res.statusCode", "http.response.status_code", "status_code", "status"))
	if xff := firstCSVToken(firstAttr(attrs, "req.headers.x-forwarded-for", "http.request.headers.x-forwarded-for")); xff != "" {
		ctx.setIfMissing("src_ip", xff)
	}
	if raddr := stripIPv6MappedPrefix(firstAttr(attrs, "req.remoteAddress", "source.ip", "client.ip", "client_ip", "remote_addr")); raddr != "" {
		ctx.setIfMissing("src_ip", raddr)
	}
	if dstIP := stripIPv6MappedPrefix(firstAttr(attrs, "destination.ip", "dest_ip", "dst_ip")); dstIP != "" {
		ctx.setIfMissing("dst_ip", dstIP)
	}

	// ECS command, DNS, container fields
	ctx.setIfMissing("process.command_line", attrs["process.command_line"])
	ctx.setIfMissing("dns.question.name", attrs["dns.question.name"])
	ctx.setIfMissing("error.type", firstAttr(attrs, "err.type", "err.name", "error.type"))
	ctx.setIfMissing("error.message", firstAttr(attrs, "err.message", "error.message"))

	if errMsg := strings.TrimSpace(attrs["err.message"]); errMsg != "" && ctx.Body != nil {
		if *ctx.Body == "" {
			*ctx.Body = errMsg
		} else if !strings.Contains(*ctx.Body, errMsg) {
			*ctx.Body = *ctx.Body + ": " + errMsg
		}
	}
	if attrs["user.name"] == "" {
		if actor := firstAttr(attrs, "actor_id", "username", "user"); actor != "" {
			attrs["user.name"] = actor
		}
	}
	return true
}

// --- 2. OCSF JSON Logs ---

type ocsfLogNormalizer struct{}

func (ocsfLogNormalizer) Name() string { return "ocsf" }

func (ocsfLogNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if attrs["class_uid"] == "" {
		return false
	}
	ctx.setIfMissing("cloud.provider", firstAttr(attrs, "cloud.provider", "metadata.product.vendor_name"))
	ctx.setIfMissing("cloud.account.id", attrs["cloud.account.uid"])
	ctx.setIfMissing("cloud.region", attrs["cloud.region"])
	ctx.setIfMissing("cloud.event_name", firstAttr(attrs, "activity_name", "api.operation", "class_name"))
	ctx.setIfMissing("cloud.event_source", firstAttr(attrs, "api.service.name", "metadata.product.name"))
	ctx.setIfMissing("src_ip", firstAttr(attrs, "src_endpoint.ip", "actor.session.issuer"))
	ctx.setIfMissing("dst_ip", attrs["dst_endpoint.ip"])
	ctx.setIfMissing("user.name", firstAttr(attrs, "actor.user.name", "actor.user.email_addr", "actor.user.uid"))
	ctx.setIfMissing("http.method", attrs["http_request.http_method"])
	ctx.setIfMissing("http.target", attrs["http_request.url.path"])
	ctx.setIfMissing("http.user_agent", attrs["http_request.user_agent"])
	ctx.setIfMissing("http.status_code", attrs["http_response.code"])
	ctx.setIfMissing("network.dst_port", attrs["dst_endpoint.port"])
	ctx.setIfMissing("network.src_port", attrs["src_endpoint.port"])
	ctx.setDefaultHost(firstAttr(attrs, "device.hostname", "dst_endpoint.hostname"))

	prod := strings.ToLower(strings.ReplaceAll(attrs["metadata.product.name"], " ", "-"))
	if prod != "" {
		ctx.setDefaultService(prod)
	} else {
		ctx.setDefaultService("ocsf")
	}

	if sevID, err := strconv.Atoi(attrs["severity_id"]); err == nil {
		switch {
		case sevID >= 5:
			ctx.setDefaultSeverity("FATAL")
		case sevID == 4:
			ctx.setDefaultSeverity("ERROR")
		case sevID == 3:
			ctx.setDefaultSeverity("WARN")
		case sevID == 2:
			ctx.setDefaultSeverity("INFO")
		case sevID == 1:
			ctx.setDefaultSeverity("INFO")
		}
	}
	ctx.setDefaultBody(firstAttr(attrs, "message", "finding_info.title", "class_name"))
	return true
}

// --- 3. Cloudflare Logpush ---

type cloudflareLogpushNormalizer struct{}

func (cloudflareLogpushNormalizer) Name() string { return "cloudflare_logpush" }

func (cloudflareLogpushNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	// Microsoft 365 Audit records also carry ClientIP alongside Workload+Operation.
	if attrs["Workload"] != "" && attrs["Operation"] != "" {
		return false
	}
	isCF := false
	if v, ok := popAttr(attrs, "ClientIP"); ok {
		attrs["src_ip"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestHost"); ok {
		attrs["http.host"] = v
		ctx.setDefaultHost(v)
		isCF = true
	}
	if v, ok := popAttr(attrs, "EdgeResponseStatus"); ok {
		attrs["http.status_code"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "RayID"); ok {
		attrs["cf.ray_id"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "WAFAction"); ok {
		attrs["cf.waf_action"] = v
		attrs["waf.action"] = strings.ToUpper(v)
		attrs["waf.webacl"] = "cloudflare-edge"
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestMethod"); ok {
		attrs["http.method"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestURI"); ok {
		attrs["http.target"] = v
		isCF = true
	}
	if v, ok := popAttr(attrs, "ClientRequestUserAgent"); ok {
		attrs["http.user_agent"] = v
		isCF = true
	}
	if !isCF {
		return false
	}
	ctx.setIfMissing("cloud.provider", "cloudflare")
	ctx.setDefaultService("cloudflare-edge")
	ctx.setDefaultBody(fmt.Sprintf("%s %s %s", attrs["http.method"], attrs["http.target"], attrs["http.status_code"]))
	status := parseECSStatusCode(attrs["http.status_code"])
	waf := strings.ToLower(attrs["cf.waf_action"])
	switch {
	case status >= 500:
		ctx.setDefaultSeverity("ERROR")
	case waf == "block" || waf == "challenge" || waf == "managed_challenge" || status >= 400:
		ctx.setDefaultSeverity("WARN")
	default:
		ctx.setDefaultSeverity("INFO")
	}
	return true
}

// --- 4. AWS WAFv2 ---

type awsWAFNormalizer struct{}

func (awsWAFNormalizer) Name() string { return "aws_wafv2" }

func (awsWAFNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if attrs["webaclId"] == "" && attrs["httpRequest.clientIp"] == "" && attrs["terminatingRuleId"] == "" {
		return false
	}
	ctx.setIfMissing("cloud.provider", "aws")
	ctx.setIfMissing("src_ip", attrs["httpRequest.clientIp"])
	wafAction := strings.ToUpper(strings.TrimSpace(attrs["action"]))
	ctx.setIfMissing("aws.waf.action", wafAction)
	ctx.setIfMissing("waf.action", wafAction)
	ctx.setIfMissing("aws.waf.rule_id", attrs["terminatingRuleId"])
	ctx.setIfMissing("aws.waf.rule_type", attrs["terminatingRuleType"])
	ctx.setIfMissing("aws.waf.webacl_id", attrs["webaclId"])
	ctx.setIfMissing("waf.webacl", attrs["webaclId"])
	ctx.setIfMissing("cloud.resource.id", attrs["webaclId"])
	ctx.setIfMissing("http.method", attrs["httpRequest.httpMethod"])
	ctx.setIfMissing("http.target", attrs["httpRequest.uri"])
	ctx.setIfMissing("geo.country", attrs["httpRequest.country"])
	if rawHdrs := strings.TrimSpace(attrs["httpRequest.headers"]); strings.HasPrefix(rawHdrs, "[") {
		var hdrs []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal([]byte(rawHdrs), &hdrs); err == nil {
			for _, h := range hdrs {
				switch strings.ToLower(strings.TrimSpace(h.Name)) {
				case "host":
					ctx.setIfMissing("http.host", h.Value)
				case "user-agent":
					ctx.setIfMissing("http.user_agent", h.Value)
				}
			}
		}
	}
	ctx.setDefaultService("aws-waf")
	act := strings.ToUpper(attrs["aws.waf.action"])
	if act == "BLOCK" || act == "CAPTCHA" || act == "CHALLENGE" {
		ctx.setDefaultSeverity("WARN")
	} else {
		ctx.setDefaultSeverity("INFO")
	}
	ctx.setDefaultBody(fmt.Sprintf("AWS WAF %s %s %s (%s)",
		attrs["aws.waf.action"], attrs["http.method"], attrs["http.target"], attrs["aws.waf.rule_id"]))
	return true
}

// --- 5. AWS CloudTrail & Falco CloudTrail ---

type awsCloudTrailNormalizer struct{}

func (awsCloudTrailNormalizer) Name() string { return "aws_cloudtrail" }

func (awsCloudTrailNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if attrs["eventSource"] == "" && attrs["eventName"] == "" && attrs["output_fields.ct.name"] == "" && attrs["source"] != "aws_cloudtrail" {
		return false
	}
	ctx.setIfMissing("cloud.provider", "aws")
	ctx.setIfMissing("cloud.account.id", firstAttr(attrs, "recipientAccountId", "userIdentity.accountId", "output_fields.ct.user.accountid"))
	ctx.setIfMissing("cloud.region", firstAttr(attrs, "awsRegion", "output_fields.ct.region"))
	ctx.setIfMissing("cloud.event_name", firstAttr(attrs, "eventName", "output_fields.ct.name"))
	ctx.setIfMissing("cloud.event_source", attrs["eventSource"])
	ctx.setIfMissing("src_ip", firstAttr(attrs, "sourceIPAddress", "output_fields.ct.srcip"))
	ctx.setIfMissing("user.name", firstAttr(attrs, "userIdentity.userName", "userIdentity.sessionContext.sessionIssuer.userName", "output_fields.ct.user", "userIdentity.arn"))
	ctx.setIfMissing("user.type", firstAttr(attrs, "userIdentity.type", "output_fields.ct.user.identitytype"))
	ctx.setIfMissing("cloud.mfa_used", attrs["additionalEventData.MFAUsed"])
	ctx.setIfMissing("cloud.error_code", firstAttr(attrs, "errorCode", "output_fields.ct.error"))
	ctx.setIfMissing("falco.rule", attrs["rule"])
	if attrs["rule"] != "" {
		ctx.setDefaultService("falco-cloudtrail")
	} else {
		ctx.setDefaultService("aws-cloudtrail")
	}
	ctx.setDefaultBody(attrs["output"])
	if ctx.SeverityRaw != nil && *ctx.SeverityRaw == "" {
		if attrs["cloud.error_code"] != "" {
			ctx.setDefaultSeverity("WARN")
		} else {
			ctx.setDefaultSeverity("INFO")
		}
	}
	ctx.setDefaultBody(fmt.Sprintf("%s %s", attrs["cloud.event_source"], attrs["cloud.event_name"]))
	return true
}

// --- 6. AWS GuardDuty ---

type awsGuardDutyNormalizer struct{}

func (awsGuardDutyNormalizer) Name() string { return "aws_guardduty" }

func (awsGuardDutyNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	isGD := attrs["source"] == "aws.guardduty" ||
		(attrs["schemaVersion"] != "" && attrs["type"] != "" && (attrs["resource.resourceType"] != "" || attrs["service.serviceName"] == "guardduty"))
	if !isGD {
		return false
	}
	ctx.setIfMissing("cloud.provider", "aws")
	ctx.setIfMissing("cloud.account.id", firstAttr(attrs, "accountId", "account"))
	ctx.setIfMissing("cloud.region", firstAttr(attrs, "region", "service.additionalInfo.region"))
	ctx.setIfMissing("cloud.event_name", attrs["type"])
	ctx.setIfMissing("cloud.event_source", "guardduty.amazonaws.com")
	ctx.setIfMissing("cloud.resource.id", firstAttr(attrs, "resource.instanceDetails.instanceId", "resource.accessKeyDetails.principalId", "arn", "id"))
	ctx.setIfMissing("src_ip", firstAttr(attrs,
		"service.action.awsApiCallAction.remoteIpDetails.ipAddressV4",
		"service.action.networkConnectionAction.remoteIpDetails.ipAddressV4",
		"service.action.dnsRequestAction.domain",
	))
	ctx.setIfMissing("user.name", attrs["resource.accessKeyDetails.userName"])
	ctx.setDefaultService("aws-guardduty")
	ctx.setDefaultBody(firstAttr(attrs, "title", "description", "type"))
	if sevFloat, err := strconv.ParseFloat(attrs["severity"], 64); err == nil && ctx.SeverityRaw != nil {
		switch {
		case sevFloat >= 7.0:
			*ctx.SeverityRaw = "ERROR"
		case sevFloat >= 4.0:
			*ctx.SeverityRaw = "WARN"
		default:
			*ctx.SeverityRaw = "INFO"
		}
	}
	return true
}

// --- 7. AWS VPC Flow Logs ---

type awsVPCFlowNormalizer struct{}

func (awsVPCFlowNormalizer) Name() string { return "aws_vpc_flow" }

func (awsVPCFlowNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if attrs["srcaddr"] == "" && attrs["dstaddr"] == "" {
		return false
	}
	ctx.setIfMissing("cloud.provider", "aws")
	ctx.setIfMissing("cloud.account.id", attrs["account-id"])
	ctx.setIfMissing("cloud.region", attrs["region"])
	ctx.setIfMissing("cloud.resource.id", attrs["interface-id"])
	ctx.setIfMissing("src_ip", attrs["srcaddr"])
	ctx.setIfMissing("dst_ip", attrs["dstaddr"])
	ctx.setIfMissing("network.src_port", attrs["srcport"])
	ctx.setIfMissing("network.dst_port", attrs["dstport"])
	ctx.setIfMissing("network.protocol", attrs["protocol"])
	ctx.setIfMissing("network.bytes", attrs["bytes"])
	act := strings.ToUpper(strings.TrimSpace(firstAttr(attrs, "action", "log-status")))
	if act != "" {
		ctx.setIfMissing("network.action", act)
		ctx.setIfMissing("waf.action", act)
	}
	ctx.setDefaultService("aws-vpc-flow")
	if act == "REJECT" {
		ctx.setDefaultSeverity("WARN")
	} else {
		ctx.setDefaultSeverity("INFO")
	}
	ctx.setDefaultBody(fmt.Sprintf("VPC Flow %s %s:%s -> %s:%s",
		attrs["network.action"], attrs["src_ip"], attrs["network.src_port"], attrs["dst_ip"], attrs["network.dst_port"]))
	return true
}

// --- 8. AWS EventBridge ECS ---

type awsEventBridgeECSNormalizer struct{}

func (awsEventBridgeECSNormalizer) Name() string { return "aws_eventbridge_ecs" }

func (awsEventBridgeECSNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if attrs["source"] != "aws.ecs" && attrs["detail.clusterArn"] == "" {
		return false
	}
	ctx.setIfMissing("cloud.provider", "aws")
	ctx.setIfMissing("cloud.account.id", attrs["account"])
	ctx.setIfMissing("cloud.region", attrs["region"])
	ctx.setIfMissing("ecs.detail_type", attrs["detail-type"])
	ctx.setIfMissing("ecs.event_name", attrs["detail.eventName"])
	ctx.setIfMissing("ecs.last_status", attrs["detail.lastStatus"])
	ctx.setIfMissing("ecs.stop_code", attrs["detail.stopCode"])
	ctx.setIfMissing("ecs.stopped_reason", attrs["detail.stoppedReason"])
	ctx.setIfMissing("ecs.service_group", attrs["detail.group"])
	if grp := strings.TrimPrefix(attrs["detail.group"], "service:"); grp != "" {
		ctx.setDefaultService(grp)
	} else {
		ctx.setDefaultService("aws-ecs")
	}
	if attrs["ecs.stop_code"] == "EssentialContainerExited" || attrs["ecs.event_name"] == "SERVICE_DEPLOYMENT_FAILED" {
		ctx.setDefaultSeverity("ERROR")
	}
	return true
}

// --- 9. Azure Activity, Entra ID, Front Door/AppGW WAF, NSG Flow & Defender ---

type azureActivityAndEntraNormalizer struct{}

func (azureActivityAndEntraNormalizer) Name() string { return "azure" }

func (azureActivityAndEntraNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	cat := strings.TrimSpace(attrs["category"])
	catLow := strings.ToLower(cat)
	opName := firstAttr(attrs, "operationName", "OperationName", "properties.operationName")
	resID := firstAttr(attrs, "resourceId", "ResourceId")
	tenantID := firstAttr(attrs, "tenantId", "properties.tenantId")

	isAzure := strings.HasPrefix(strings.ToUpper(resID), "/SUBSCRIPTIONS/") ||
		catLow == "signinlogs" || catLow == "auditlogs" ||
		catLow == "noninteractiveusersigninlogs" || catLow == "serviceprincipalsigninlogs" ||
		catLow == "frontdoorwebapplicationfirewalllog" || catLow == "applicationgatewayfirewalllog" ||
		catLow == "networksecuritygroupevent" || catLow == "networksecuritygroupflowevent" ||
		attrs["callerIpAddress"] != "" || attrs["properties.ipAddress"] != "" && tenantID != ""
	if !isAzure {
		return false
	}

	ctx.setIfMissing("cloud.provider", "azure")
	if sub := extractAzureSubscription(resID); sub != "" {
		ctx.setIfMissing("cloud.account.id", sub)
	} else if tenantID != "" {
		ctx.setIfMissing("cloud.account.id", tenantID)
	}
	ctx.setIfMissing("cloud.region", firstAttr(attrs, "location", "properties.location.countryOrRegion"))
	ctx.setIfMissing("cloud.resource.id", resID)
	ctx.setIfMissing("cloud.event_name", opName)
	ctx.setIfMissing("cloud.event_source", firstAttr(attrs, "resourceProviderName", "category"))
	ctx.setIfMissing("src_ip", firstAttr(attrs, "callerIpAddress", "properties.ipAddress", "properties.clientIp"))
	ctx.setIfMissing("user.name", firstAttr(attrs,
		"identity.claims.upn",
		"properties.userPrincipalName",
		"properties.initiatedBy.user.userPrincipalName",
		"properties.initiatedBy.app.displayName",
		"properties.servicePrincipalName",
		"caller",
	))
	ctx.setIfMissing("cloud.error_code", firstAttr(attrs, "properties.status.errorCode", "properties.statusCode", "resultType"))
	ctx.setIfMissing("http.target", firstAttr(attrs, "properties.requestUri", "properties.httpRequestUri"))
	ctx.setIfMissing("http.method", attrs["properties.httpMethod"])
	ctx.setIfMissing("http.user_agent", attrs["properties.userAgent"])

	switch {
	case strings.Contains(catLow, "firewall"):
		wafAct := strings.ToUpper(firstAttr(attrs, "properties.action", "properties.ruleAction"))
		ctx.setIfMissing("azure.waf.action", wafAct)
		ctx.setIfMissing("waf.action", wafAct)
		ctx.setIfMissing("waf.webacl", firstAttr(attrs, "properties.policyId", "resourceId"))
		ctx.setDefaultService("azure-waf")
		if wafAct == "BLOCK" || wafAct == "DENY" {
			ctx.setDefaultSeverity("WARN")
		}
	case strings.Contains(catLow, "signin") || catLow == "auditlogs":
		ctx.setDefaultService("azure-entra-id")
		if errCode := attrs["properties.status.errorCode"]; errCode != "" && errCode != "0" {
			ctx.setDefaultSeverity("WARN")
		}
		if res := strings.ToLower(attrs["resultType"]); res != "" && res != "0" && res != "success" {
			ctx.setDefaultSeverity("WARN")
		}
	case strings.Contains(catLow, "networksecuritygroup"):
		ctx.setDefaultService("azure-nsg-flow")
	default:
		ctx.setDefaultService("azure-activity")
	}

	if ctx.SeverityRaw != nil && *ctx.SeverityRaw == "" {
		switch strings.ToLower(firstAttr(attrs, "level", "resultSignature", "properties.severity")) {
		case "critical", "fatal":
			ctx.setDefaultSeverity("FATAL")
		case "error", "failed", "failure", "high":
			ctx.setDefaultSeverity("ERROR")
		case "warning", "warn", "medium":
			ctx.setDefaultSeverity("WARN")
		default:
			ctx.setDefaultSeverity("INFO")
		}
	}
	ctx.setDefaultBody(firstAttr(attrs, "operationName", "properties.status.failureReason", "category"))
	return true
}

func extractAzureSubscription(resourceID string) string {
	const prefix = "/subscriptions/"
	low := strings.ToLower(resourceID)
	idx := strings.Index(low, prefix)
	if idx < 0 {
		return ""
	}
	rest := resourceID[idx+len(prefix):]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	return strings.TrimSpace(rest)
}

// --- 10. GCP Cloud Audit, Cloud Armor, VPC Flow & SCC ---

type gcpCloudAuditAndSecurityNormalizer struct{}

func (gcpCloudAuditAndSecurityNormalizer) Name() string { return "gcp" }

func (gcpCloudAuditAndSecurityNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	logName := attrs["logName"]
	protoMethod := attrs["protoPayload.methodName"]
	armorAction := firstAttr(attrs, "jsonPayload.enforcedSecurityPolicy.outcome", "jsonPayload.enforcedSecurityPolicy.name")
	isGCPLogName := strings.HasPrefix(logName, "projects/") || strings.HasPrefix(logName, "organizations/") ||
		strings.HasPrefix(logName, "folders/") || strings.HasPrefix(logName, "billingAccounts/")
	isGCP := isGCPLogName || protoMethod != "" || armorAction != "" || strings.Contains(attrs["protoPayload.@type"], "AuditLog")
	if !isGCP {
		return false
	}

	ctx.setIfMissing("cloud.provider", "gcp")
	if proj := firstAttr(attrs, "resource.labels.project_id", extractGCPProject(logName)); proj != "" {
		ctx.setIfMissing("cloud.account.id", proj)
	}
	ctx.setIfMissing("cloud.region", firstAttr(attrs, "resource.labels.location", "resource.labels.region", "resource.labels.zone"))
	ctx.setIfMissing("cloud.event_name", firstAttr(attrs, "protoPayload.methodName", "jsonPayload.enforcedSecurityPolicy.name"))
	ctx.setIfMissing("cloud.event_source", firstAttr(attrs, "protoPayload.serviceName", "resource.type"))
	ctx.setIfMissing("cloud.resource.id", firstAttr(attrs, "protoPayload.resourceName", "resource.labels.backend_service_name"))
	ctx.setIfMissing("user.name", attrs["protoPayload.authenticationInfo.principalEmail"])
	ctx.setIfMissing("src_ip", firstAttr(attrs,
		"protoPayload.requestMetadata.callerIp",
		"httpRequest.remoteIp",
		"jsonPayload.connection.src_ip",
	))
	ctx.setIfMissing("dst_ip", attrs["jsonPayload.connection.dest_ip"])
	ctx.setIfMissing("http.method", attrs["httpRequest.requestMethod"])
	ctx.setIfMissing("http.target", attrs["httpRequest.requestUrl"])
	ctx.setIfMissing("http.status_code", attrs["httpRequest.status"])
	ctx.setIfMissing("http.user_agent", firstAttr(attrs, "httpRequest.userAgent", "protoPayload.requestMetadata.callerSuppliedUserAgent"))

	if code := attrs["protoPayload.status.code"]; code != "" && code != "0" {
		ctx.setIfMissing("cloud.error_code", code)
	}

	switch {
	case attrs["jsonPayload.enforcedSecurityPolicy.outcome"] != "" || attrs["jsonPayload.enforcedSecurityPolicy.name"] != "":
		act := strings.ToUpper(strings.TrimSpace(attrs["jsonPayload.enforcedSecurityPolicy.outcome"]))
		if act != "" {
			ctx.setIfMissing("gcp.armor.action", act)
			if act == "DENY" {
				ctx.setIfMissing("waf.action", "BLOCK")
				ctx.setDefaultSeverity("WARN")
			} else {
				ctx.setIfMissing("waf.action", act)
			}
		}
		ctx.setIfMissing("waf.webacl", attrs["jsonPayload.enforcedSecurityPolicy.name"])
		ctx.setDefaultService("gcp-cloud-armor")
	case attrs["jsonPayload.connection.src_ip"] != "" && attrs["jsonPayload.connection.dest_ip"] != "":
		ctx.setIfMissing("network.src_port", attrs["jsonPayload.connection.src_port"])
		ctx.setIfMissing("network.dst_port", attrs["jsonPayload.connection.dest_port"])
		ctx.setIfMissing("network.bytes", attrs["jsonPayload.bytes_sent"])
		ctx.setDefaultService("gcp-vpc-flow")
	default:
		ctx.setDefaultService("gcp-audit")
	}

	if ctx.SeverityRaw != nil && (*ctx.SeverityRaw == "" || strings.EqualFold(*ctx.SeverityRaw, "NOTICE")) {
		switch strings.ToUpper(strings.TrimSpace(attrs["severity"])) {
		case "EMERGENCY", "ALERT", "CRITICAL":
			*ctx.SeverityRaw = "FATAL"
		case "ERROR":
			*ctx.SeverityRaw = "ERROR"
		case "WARNING":
			*ctx.SeverityRaw = "WARN"
		default:
			if attrs["cloud.error_code"] != "" {
				*ctx.SeverityRaw = "WARN"
			} else if *ctx.SeverityRaw == "" {
				*ctx.SeverityRaw = "INFO"
			}
		}
	}
	ctx.setDefaultBody(firstAttr(attrs, "protoPayload.status.message", "protoPayload.methodName", "jsonPayload.enforcedSecurityPolicy.name"))
	return true
}

func extractGCPProject(logName string) string {
	for _, prefix := range []string{"projects/", "organizations/", "folders/", "billingAccounts/"} {
		if strings.HasPrefix(logName, prefix) {
			rest := logName[len(prefix):]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				return rest[:slash]
			}
			return rest
		}
	}
	return ""
}

// --- 11. Kubernetes Audit Logs ---

type kubernetesAuditNormalizer struct{}

func (kubernetesAuditNormalizer) Name() string { return "kubernetes_audit" }

func (kubernetesAuditNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if attrs["kind"] != "Event" || !strings.Contains(attrs["apiVersion"], "audit.k8s.io") || attrs["verb"] == "" {
		return false
	}
	ctx.setIfMissing("k8s.verb", attrs["verb"])
	ctx.setIfMissing("k8s.stage", attrs["stage"])
	ctx.setIfMissing("k8s.namespace", attrs["objectRef.namespace"])
	ctx.setIfMissing("k8s.resource", attrs["objectRef.resource"])
	ctx.setIfMissing("k8s.resource_name", attrs["objectRef.name"])
	ctx.setIfMissing("k8s.subresource", attrs["objectRef.subresource"])
	ctx.setIfMissing("user.name", attrs["user.username"])
	ctx.setIfMissing("http.target", attrs["requestURI"])
	ctx.setIfMissing("http.user_agent", attrs["userAgent"])
	ctx.setIfMissing("http.status_code", attrs["responseStatus.code"])
	ctx.setIfMissing("cloud.event_name", fmt.Sprintf("%s %s", attrs["verb"], firstAttr(attrs, "objectRef.resource", "requestURI")))
	if ips := firstAttr(attrs, "sourceIPs"); strings.HasPrefix(ips, "[") {
		var ipList []string
		if json.Unmarshal([]byte(ips), &ipList) == nil && len(ipList) > 0 {
			ctx.setIfMissing("src_ip", stripIPv6MappedPrefix(ipList[0]))
		}
	}
	ctx.setDefaultService("k8s-audit")
	status := parseECSStatusCode(attrs["http.status_code"])
	if status == 401 || status == 403 || status >= 500 {
		ctx.setDefaultSeverity("WARN")
	} else {
		ctx.setDefaultSeverity("INFO")
	}
	ctx.setDefaultBody(fmt.Sprintf("k8s %s %s/%s by %s",
		attrs["k8s.verb"], attrs["k8s.namespace"], firstAttr(attrs, "k8s.resource_name", "k8s.resource"), attrs["user.name"]))
	return true
}

// --- 12. SaaS & Identity Providers (Okta, GitHub Audit, M365, Google Workspace) ---

type saasAndIdentityNormalizer struct{}

func (saasAndIdentityNormalizer) Name() string { return "saas_identity" }

func (saasAndIdentityNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	switch {
	case attrs["eventType"] != "" && (attrs["actor.alternateId"] != "" || attrs["uuid"] != ""):
		ctx.setIfMissing("cloud.provider", "okta")
		ctx.setIfMissing("cloud.event_name", attrs["eventType"])
		ctx.setIfMissing("user.name", firstAttr(attrs, "actor.alternateId", "actor.displayName", "actor.id"))
		ctx.setIfMissing("src_ip", attrs["client.ipAddress"])
		ctx.setIfMissing("http.user_agent", attrs["client.userAgent.rawUserAgent"])
		ctx.setIfMissing("event.outcome", attrs["outcome.result"])
		ctx.setDefaultService("okta")
		if strings.EqualFold(attrs["outcome.result"], "FAILURE") || strings.EqualFold(attrs["outcome.result"], "DENY") {
			ctx.setDefaultSeverity("WARN")
		}
		ctx.setDefaultBody(firstAttr(attrs, "displayMessage", "eventType"))
		return true
	case attrs["action"] != "" && (attrs["org"] != "" || attrs["actor"] != "") && attrs["webaclId"] == "" && attrs["srcaddr"] == "":
		ctx.setIfMissing("cloud.provider", "github")
		ctx.setIfMissing("cloud.event_name", attrs["action"])
		ctx.setIfMissing("cloud.account.id", attrs["org"])
		ctx.setIfMissing("user.name", attrs["actor"])
		ctx.setIfMissing("src_ip", attrs["actor_location.country_code"])
		if attrs["actor_ip"] != "" {
			attrs["src_ip"] = attrs["actor_ip"]
		}
		ctx.setIfMissing("cloud.resource.id", firstAttr(attrs, "repo", "org"))
		ctx.setDefaultService("github-audit")
		ctx.setDefaultBody(fmt.Sprintf("%s by %s", attrs["action"], firstAttr(attrs, "actor", "org")))
		return true
	case attrs["Workload"] != "" && attrs["Operation"] != "":
		ctx.setIfMissing("cloud.provider", "microsoft-365")
		ctx.setIfMissing("cloud.account.id", attrs["OrganizationId"])
		ctx.setIfMissing("cloud.event_name", attrs["Operation"])
		ctx.setIfMissing("cloud.event_source", attrs["Workload"])
		ctx.setIfMissing("user.name", attrs["UserId"])
		ctx.setIfMissing("src_ip", stripIPv6MappedPrefix(attrs["ClientIP"]))
		ctx.setIfMissing("event.outcome", attrs["ResultStatus"])
		ctx.setDefaultService("m365-" + strings.ToLower(attrs["Workload"]))
		if strings.Contains(strings.ToLower(attrs["ResultStatus"]), "fail") {
			ctx.setDefaultSeverity("WARN")
		}
		ctx.setDefaultBody(fmt.Sprintf("%s %s (%s)", attrs["Workload"], attrs["Operation"], attrs["UserId"]))
		return true
	case attrs["id.applicationName"] != "" && attrs["actor.email"] != "":
		ctx.setIfMissing("cloud.provider", "google-workspace")
		ctx.setIfMissing("cloud.account.id", attrs["id.customerId"])
		ctx.setIfMissing("cloud.event_source", attrs["id.applicationName"])
		ctx.setIfMissing("user.name", attrs["actor.email"])
		ctx.setIfMissing("src_ip", attrs["ipAddress"])
		ctx.setDefaultService("google-workspace-" + strings.ToLower(attrs["id.applicationName"]))
		return true
	}
	return false
}

// --- 13. Falco, Tetragon, Suricata EVE & Web Proxy JSON ---

type securityTelemetryNormalizer struct{}

func (securityTelemetryNormalizer) Name() string { return "security_telemetry" }

func (securityTelemetryNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	switch {
	case attrs["process_exec.process.binary"] != "" || attrs["process_kprobe.function_name"] != "":
		bin := firstAttr(attrs, "process_exec.process.binary", "process_kprobe.process.binary")
		args := firstAttr(attrs, "process_exec.process.arguments", "process_kprobe.process.arguments")
		ctx.setIfMissing("process.executable", bin)
		ctx.setIfMissing("process.command_line", strings.TrimSpace(bin+" "+args))
		ctx.setIfMissing("k8s.pod_name", firstAttr(attrs, "process_exec.process.pod.name", "process_kprobe.process.pod.name"))
		ctx.setIfMissing("k8s.namespace", firstAttr(attrs, "process_exec.process.pod.namespace", "process_kprobe.process.pod.namespace"))
		ctx.setDefaultHost(attrs["node_name"])
		ctx.setDefaultService("tetragon")
		ctx.setDefaultBody(ctx.Attrs["process.command_line"])
		return true
	case attrs["event_type"] != "" && (attrs["src_ip"] != "" || attrs["dest_ip"] != ""):
		ctx.setIfMissing("dst_ip", attrs["dest_ip"])
		ctx.setIfMissing("network.src_port", attrs["src_port"])
		ctx.setIfMissing("network.dst_port", attrs["dest_port"])
		ctx.setIfMissing("network.protocol", attrs["proto"])
		ctx.setIfMissing("dns.question.name", attrs["dns.rrname"])
		ctx.setIfMissing("http.host", attrs["http.hostname"])
		ctx.setIfMissing("http.target", attrs["http.url"])
		ctx.setIfMissing("http.method", attrs["http.http_method"])
		ctx.setIfMissing("http.status_code", attrs["http.status"])
		ctx.setIfMissing("http.user_agent", attrs["http.http_user_agent"])
		ctx.setDefaultService("suricata")
		if sig := attrs["alert.signature"]; sig != "" {
			ctx.setDefaultSeverity("WARN")
			ctx.setDefaultBody(sig)
		} else {
			ctx.setDefaultBody(fmt.Sprintf("%s %s -> %s", attrs["event_type"], attrs["src_ip"], attrs["dst_ip"]))
		}
		return true
	case attrs["rule"] != "" && attrs["output"] != "" && attrs["falco.rule"] == "":
		ctx.setIfMissing("falco.rule", attrs["rule"])
		ctx.setIfMissing("src_ip", firstAttr(attrs, "output_fields.fd.cip", "output_fields.fd.rip"))
		ctx.setIfMissing("user.name", attrs["output_fields.user.name"])
		ctx.setIfMissing("process.command_line", attrs["output_fields.proc.cmdline"])
		ctx.setIfMissing("container.id", attrs["output_fields.container.id"])
		ctx.setIfMissing("k8s.namespace", attrs["output_fields.k8s.ns.name"])
		ctx.setIfMissing("k8s.pod_name", attrs["output_fields.k8s.pod.name"])
		ctx.setDefaultService("falco")
		ctx.setDefaultBody(attrs["output"])
		return true
	}
	return false
}

// --- 14. Cloud Log Group & Final Body Fallback ---

type cloudLogGroupFallbackNormalizer struct{}

func (cloudLogGroupFallbackNormalizer) Name() string { return "cloud_log_group_fallback" }

func (cloudLogGroupFallbackNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	if ctx.isDefaultService() {
		if lg := strings.TrimSpace(attrs["cloudwatch.log.group.name"]); lg != "" {
			clean := strings.Trim(lg, "/")
			if idx := strings.LastIndexByte(clean, '/'); idx >= 0 && idx+1 < len(clean) {
				*ctx.Service = clean[idx+1:]
			} else {
				*ctx.Service = clean
			}
		}
	}
	if ctx.SynthesizeBody && ctx.Body != nil && *ctx.Body == "" {
		if act := firstAttr(attrs, "activity_name", "cloud.event_name", "event.action"); act != "" {
			*ctx.Body = act
		}
	}
	return true
}
