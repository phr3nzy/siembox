package storage_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

func makeWAFLogCorpus(n int, rng *rand.Rand, baseTS int64, seqStart uint64) []model.LogRecord {
	countries := []string{"US", "GB", "DE", "FR", "SG", "JP", "AE", "CA", "NL", "BR"}
	actions := []string{"ALLOW", "ALLOW", "ALLOW", "ALLOW", "BLOCK"}
	rules := []string{"Default_Action", "AWS-AWSManagedRulesCommonRuleSet", "AWS-AWSManagedRulesKnownBadInputsRuleSet", "CrowdSecBlockIP"}
	ruleTypes := []string{"REGULAR", "MANAGED_RULE_GROUP", "RATE_BASED"}
	hosts := []string{"api.acme-shop.com", "portal.acme-shop.com", "app.acme-shop.com", "shop.acme-shop.com"}
	uris := []string{"/v1/payments/quotes", "/v1/auth/session", "/v1/transfers", "/graphql", "/assets/app.js", "/wp-login.php", "/.env"}
	methods := []string{"GET", "POST", "PUT", "OPTIONS"}
	uas := []string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
		"axios/1.7.7",
		"curl/8.5.0",
	}

	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i)*int64(time.Millisecond)*5
		tsMillis := ts / int64(time.Millisecond)
		action := actions[rng.IntN(len(actions))]
		rule := rules[0]
		rtype := ruleTypes[0]
		if action == "BLOCK" {
			rule = rules[1+rng.IntN(len(rules)-1)]
			rtype = ruleTypes[1+rng.IntN(len(ruleTypes)-1)]
		}
		country := countries[rng.IntN(len(countries))]
		host := hosts[rng.IntN(len(hosts))]
		uri := uris[rng.IntN(len(uris))]
		method := methods[rng.IntN(len(methods))]
		ua := uas[rng.IntN(len(uas))]
		clientIP := fmt.Sprintf("%d.%d.%d.%d", 18+rng.IntN(180), rng.IntN(255), rng.IntN(255), 1+rng.IntN(254))
		reqID := fmt.Sprintf("%016x%016x==", rng.Uint64(), rng.Uint64())
		traceHdr := fmt.Sprintf("1-%08x-%024x", uint32(ts/1e9), rng.Uint64())
		args := ""
		if rng.IntN(4) == 0 {
			args = fmt.Sprintf("currency=USD&limit=%d", 10+rng.IntN(90))
		}

		body := fmt.Sprintf(
			`{"timestamp":%d,"formatVersion":1,"webaclId":"arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/acme-prod-api/a1b2c3d4-5678-90ab-cdef-111122223333","terminatingRuleId":%q,"terminatingRuleType":%q,"action":%q,"terminatingRuleMatchDetails":[],"httpSourceName":"ALB","httpSourceId":"123456789012-app/acme-prod-alb/0123456789abcdef","ruleGroupList":[{"ruleGroupId":"AWS#AWSManagedRulesCommonRuleSet","terminatingRule":null,"nonTerminatingMatchingRules":[],"excludedRules":null},{"ruleGroupId":"AWS#AWSManagedRulesBotControlRuleSet","terminatingRule":null,"nonTerminatingMatchingRules":[{"ruleId":"awswaf:managed:aws:bot-control:signal:non_browser_user_agent","action":"COUNT","ruleMatchDetails":[]}],"excludedRules":null}],"rateBasedRuleList":[],"nonTerminatingMatchingRules":[],"requestHeadersInserted":null,"responseCodeSent":null,"httpRequest":{"clientIp":%q,"country":%q,"headers":[{"name":"Host","value":%q},{"name":"User-Agent","value":%q},{"name":"Accept","value":"application/json, text/plain, */*"},{"name":"Accept-Encoding","value":"gzip, deflate, br"},{"name":"Accept-Language","value":"en-US,en;q=0.9"},{"name":"X-Forwarded-For","value":%q},{"name":"X-Forwarded-Proto","value":"https"},{"name":"X-Forwarded-Port","value":"443"},{"name":"X-Amzn-Trace-Id","value":%q},{"name":"Connection","value":"keep-alive"}],"uri":%q,"args":%q,"httpVersion":"HTTP/1.1","httpMethod":%q,"requestId":%q}}`,
			tsMillis, rule, rtype, action, clientIP, country, host, ua, clientIP, traceHdr, uri, args, method, reqID,
		)

		sev := "INFO"
		sevNum := int32(9)
		if action == "BLOCK" {
			sev = "WARN"
			sevNum = 13
		}
		rows[i] = model.LogRecord{
			TenantID:    "acme-prod",
			Seq:         seqStart + uint64(i),
			Timestamp:   ts,
			IngestTS:    ts + int64(20*time.Millisecond),
			Severity:    sev,
			SeverityNum: sevNum,
			Service:     "aws-waf",
			Host:        "acme-siem-node",
			Body:        body,
			Attrs: map[string]string{
				"cloudwatch.log.group.name": "aws-waf-logs-acme-prod-api",
				"aws.region":                "eu-west-1",
				"http.client_ip":            clientIP,
				"waf.action":                action,
			},
		}
	}
	return rows
}

func makeVPCFlowCorpus(n int, rng *rand.Rand, baseTS int64, seqStart uint64) []model.LogRecord {
	enis := []string{"eni-0a1b2c3d4e5f60001", "eni-0a1b2c3d4e5f60002", "eni-0a1b2c3d4e5f60003"}
	actions := []string{"ACCEPT", "ACCEPT", "ACCEPT", "ACCEPT", "REJECT"}
	dstPorts := []int{443, 5432, 6379, 8080, 22, 53}
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i)*int64(time.Millisecond)*5
		startSec := ts / 1e9
		endSec := startSec + 30
		eni := enis[rng.IntN(len(enis))]
		srcIP := fmt.Sprintf("10.0.%d.%d", rng.IntN(16), 1+rng.IntN(250))
		dstIP := fmt.Sprintf("10.0.%d.%d", 16+rng.IntN(16), 1+rng.IntN(250))
		if rng.IntN(3) == 0 {
			srcIP = fmt.Sprintf("198.51.%d.%d", rng.IntN(255), 1+rng.IntN(254))
		}
		srcPort := 32768 + rng.IntN(28000)
		dstPort := dstPorts[rng.IntN(len(dstPorts))]
		proto := 6
		if dstPort == 53 {
			proto = 17
		}
		pkts := 1 + rng.IntN(120)
		bytes := pkts * (64 + rng.IntN(1400))
		action := actions[rng.IntN(len(actions))]
		body := fmt.Sprintf(
			"2 123456789012 %s %s %s %d %d %d %d %d %d %d %s OK",
			eni, srcIP, dstIP, srcPort, dstPort, proto, pkts, bytes, startSec, endSec, action,
		)
		sev := "INFO"
		sevNum := int32(9)
		if action == "REJECT" {
			sev = "WARN"
			sevNum = 13
		}
		rows[i] = model.LogRecord{
			TenantID:    "acme-prod",
			Seq:         seqStart + uint64(i),
			Timestamp:   ts,
			IngestTS:    ts + int64(50*time.Millisecond),
			Severity:    sev,
			SeverityNum: sevNum,
			Service:     "vpc-flow",
			Host:        "acme-siem-node",
			Body:        body,
			Attrs: map[string]string{
				"cloudwatch.log.group.name": "/aws/vpc/acme-prod-flow-logs",
				"cloudwatch.log.stream":     eni + "-all",
			},
		}
	}
	return rows
}

func makeECSCorpus(n int, rng *rand.Rand, baseTS int64, seqStart uint64) []model.LogRecord {
	services := []string{"acme-prod-api", "acme-prod-web"}
	routes := []string{"/v1/quotes", "/v1/transfers", "/v1/accounts/me", "/v1/webhooks/stripe", "/api/orders"}
	methods := []string{"GET", "POST", "PUT"}
	statuses := []int{200, 200, 200, 201, 400, 401, 500}
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i)*int64(time.Millisecond)*5
		svc := services[rng.IntN(len(services))]
		route := routes[rng.IntN(len(routes))]
		method := methods[rng.IntN(len(methods))]
		status := statuses[rng.IntN(len(statuses))]
		durMS := 4 + rng.IntN(250)
		reqID := fmt.Sprintf("req_%012x", rng.Uint64()&0xffffffffffff)
		userID := fmt.Sprintf("usr_%06d", rng.IntN(500))
		clientIP := fmt.Sprintf("172.16.%d.%d", rng.IntN(8), 1+rng.IntN(250))
		level := "info"
		sev := "INFO"
		sevNum := int32(9)
		if status >= 500 {
			level = "error"
			sev = "ERROR"
			sevNum = 17
		} else if status >= 400 {
			level = "warn"
			sev = "WARN"
			sevNum = 13
		}
		body := fmt.Sprintf(
			`{"ts":%q,"level":%q,"service":%q,"method":%q,"path":%q,"status":%d,"duration_ms":%d,"request_id":%q,"user_id":%q,"client_ip":%q,"msg":"request completed"}`,
			time.Unix(0, ts).UTC().Format(time.RFC3339Nano), level, svc, method, route, status, durMS, reqID, userID, clientIP,
		)
		rows[i] = model.LogRecord{
			TenantID:    "acme-prod",
			Seq:         seqStart + uint64(i),
			Timestamp:   ts,
			IngestTS:    ts + int64(15*time.Millisecond),
			Severity:    sev,
			SeverityNum: sevNum,
			Service:     svc,
			Host:        fmt.Sprintf("ecs-task-%02d", rng.IntN(6)+1),
			Body:        body,
			Attrs: map[string]string{
				"cloudwatch.log.group.name": "/aws/ecs/" + svc,
				"env":                       "prod",
			},
		}
	}
	return rows
}

func makeCloudTrailCorpus(n int, rng *rand.Rand, baseTS int64, seqStart uint64) []model.LogRecord {
	events := []struct {
		source string
		name   string
		err    string
	}{
		{"sts.amazonaws.com", "AssumeRole", ""},
		{"secretsmanager.amazonaws.com", "GetSecretValue", ""},
		{"kms.amazonaws.com", "Decrypt", ""},
		{"iam.amazonaws.com", "GetRole", ""},
		{"ec2.amazonaws.com", "DescribeInstances", ""},
		{"iam.amazonaws.com", "CreateAccessKey", "AccessDenied"},
	}
	roles := []string{"acme-prod-api-task", "acme-prod-worker-task", "github-actions-deploy", "secops-audit"}
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i)*int64(time.Millisecond)*5
		ev := events[rng.IntN(len(events))]
		role := roles[rng.IntN(len(roles))]
		srcIP := fmt.Sprintf("52.94.%d.%d", rng.IntN(64), 1+rng.IntN(254))
		eventID := fmt.Sprintf("%08x-%04x-4%03x-8%03x-%012x", rng.Uint32(), rng.Uint32()&0xffff, rng.Uint32()&0xfff, rng.Uint32()&0xfff, rng.Uint64()&0xffffffffffff)
		body := fmt.Sprintf(
			`{"version":"0","id":%q,"detail-type":"AWS API Call via CloudTrail","source":"aws.sts","account":"123456789012","time":%q,"region":"eu-west-1","detail":{"eventVersion":"1.09","userIdentity":{"type":"AssumedRole","principalId":"AROA1234567890EXAMPLE:%s","arn":"arn:aws:sts::123456789012:assumed-role/%s/session-%d","accountId":"123456789012"},"eventTime":%q,"eventSource":%q,"eventName":%q,"awsRegion":"eu-west-1","sourceIPAddress":%q,"userAgent":"aws-sdk-go-v2/1.30.0","errorCode":%q,"requestParameters":{"roleSessionName":"ecs-session"},"eventID":%q,"readOnly":true,"eventType":"AwsApiCall"}}`,
			eventID, time.Unix(0, ts).UTC().Format(time.RFC3339), role, role, rng.IntN(50), time.Unix(0, ts).UTC().Format(time.RFC3339), ev.source, ev.name, srcIP, ev.err, eventID,
		)
		sev := "INFO"
		sevNum := int32(9)
		if ev.err != "" {
			sev = "WARN"
			sevNum = 13
		}
		rows[i] = model.LogRecord{
			TenantID:    "acme-prod",
			Seq:         seqStart + uint64(i),
			Timestamp:   ts,
			IngestTS:    ts + int64(30*time.Millisecond),
			Severity:    sev,
			SeverityNum: sevNum,
			Service:     "cloudtrail",
			Host:        "acme-siem-node",
			Body:        body,
			Attrs: map[string]string{
				"cloudwatch.log.group.name": "/aws/events/acme-prod-ecs-security",
				"aws.region":                "eu-west-1",
			},
		}
	}
	return rows
}

func makeCISupplyChainCorpus(n int, rng *rand.Rand, baseTS int64, seqStart uint64) []model.LogRecord {
	projects := []string{"acme/checkout-api", "acme/storefront-web", "acme/billing-worker"}
	branches := []string{"main", "main", "release/v2.4", "feat/siem"}
	sources := []string{"push", "schedule", "merge_request_event"}
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i)*int64(time.Millisecond)*5
		proj := projects[rng.IntN(len(projects))]
		branch := branches[rng.IntN(len(branches))]
		src := sources[rng.IntN(len(sources))]
		crit := rng.IntN(2)
		high := rng.IntN(5)
		digest := fmt.Sprintf("sha256:%016x%016x%016x%016x", rng.Uint64(), rng.Uint64(), rng.Uint64(), rng.Uint64())
		body := fmt.Sprintf(`{"activity_name":"ci_security_scan","project":%q,"ref":%q,"pipeline_source":%q,"critical_count":%d,"high_count":%d,"image_digest":%q}`, proj, branch, src, crit, high, digest)
		rows[i] = model.LogRecord{
			TenantID:    "acme-prod",
			Seq:         seqStart + uint64(i),
			Timestamp:   ts,
			IngestTS:    ts + int64(10*time.Millisecond),
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     "gitlab-ci",
			Host:        "gitlab-runner-01",
			Body:        body,
			Attrs: map[string]string{
				"cloudwatch.log.group.name": "/acme/prod/ci-supply-chain",
				"activity_name":             "ci_security_scan",
				"project":                   proj,
				"ref":                       branch,
				"pipeline_source":           src,
				"critical_count":            fmt.Sprintf("%d", crit),
				"high_count":                fmt.Sprintf("%d", high),
				"image_digest":              digest,
			},
		}
	}
	return rows
}

func makeMixedAcmeCorpus(n int) []model.LogRecord {
	rng := rand.New(rand.NewPCG(42, 1337))
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()
	wafN := (n * 40) / 100
	vpcN := (n * 25) / 100
	ecsN := (n * 20) / 100
	ctN := (n * 10) / 100
	ciN := n - wafN - vpcN - ecsN - ctN

	waf := makeWAFLogCorpus(wafN, rng, baseTS, 1)
	vpc := makeVPCFlowCorpus(vpcN, rng, baseTS, uint64(1+wafN))
	ecs := makeECSCorpus(ecsN, rng, baseTS, uint64(1+wafN+vpcN))
	ct := makeCloudTrailCorpus(ctN, rng, baseTS, uint64(1+wafN+vpcN+ecsN))
	ci := makeCISupplyChainCorpus(ciN, rng, baseTS, uint64(1+wafN+vpcN+ecsN+ctN))

	out := make([]model.LogRecord, 0, n)
	out = append(out, waf...)
	out = append(out, vpc...)
	out = append(out, ecs...)
	out = append(out, ct...)
	out = append(out, ci...)
	// Interleave deterministically by timestamp/seq.
	for i := range out {
		out[i].Timestamp = baseTS + int64(i)*int64(time.Millisecond)
		out[i].IngestTS = out[i].Timestamp + int64(25*time.Millisecond)
		out[i].Seq = uint64(i + 1)
	}
	return out
}

func makeOTLPRandomIDsCorpus(n int) []model.LogRecord {
	rng := rand.New(rand.NewPCG(99, 2026))
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()
	rows := make([]model.LogRecord, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i)*int64(time.Millisecond)
		rows[i] = model.LogRecord{
			TenantID:    "acme-prod",
			Seq:         uint64(i + 1),
			Timestamp:   ts,
			IngestTS:    ts + int64(10*time.Millisecond),
			TraceID:     fmt.Sprintf("%016x%016x", rng.Uint64(), rng.Uint64()),
			SpanID:      fmt.Sprintf("%016x", rng.Uint64()),
			Severity:    "INFO",
			SeverityNum: 9,
			Service:     fmt.Sprintf("svc-%d", i%6),
			Host:        fmt.Sprintf("prod-node-%02d", i%8),
			Body:        fmt.Sprintf("handled request id=%d status=200 latency_ms=%d", i, 5+rng.IntN(80)),
			Attrs: map[string]string{
				"http.method":      "POST",
				"http.status_code": "200",
				"env":              "prod",
			},
		}
	}
	return rows
}

func makeCorpusSpans(n int) []model.SpanRecord {
	rng := rand.New(rand.NewPCG(77, 888))
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()
	ops := []string{"POST /v1/transfers", "GET /v1/quotes", "SELECT payments", "REDIS GET session"}
	rows := make([]model.SpanRecord, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i)*int64(time.Millisecond)
		dur := int64(500_000 + rng.IntN(25_000_000))
		status := "OK"
		statusMsg := ""
		var events []model.SpanEvent
		if i%20 == 0 {
			status = "ERROR"
			statusMsg = "context deadline exceeded"
			events = []model.SpanEvent{{
				Timestamp: ts + dur/2,
				Name:      "exception",
				Attrs:     map[string]string{"exception.type": "TimeoutError", "retryable": "true"},
			}}
		}
		rows[i] = model.SpanRecord{
			TenantID:     "acme-prod",
			Seq:          uint64(i + 1),
			Timestamp:    ts,
			EndTimestamp: ts + dur,
			DurationNS:   dur,
			TraceID:      fmt.Sprintf("%016x%016x", rng.Uint64(), rng.Uint64()),
			SpanID:       fmt.Sprintf("%016x", rng.Uint64()),
			ParentSpanID: fmt.Sprintf("%016x", rng.Uint64()),
			Service:      fmt.Sprintf("acme-svc-%d", i%5),
			Operation:    ops[i%len(ops)],
			Kind:         "SERVER",
			StatusCode:   status,
			StatusMsg:    statusMsg,
			Host:         fmt.Sprintf("ecs-task-%02d", i%8),
			Attrs: map[string]string{
				"http.method":      "POST",
				"http.status_code": "200",
				"peer.service":     "postgres",
				"env":              "prod",
			},
			Events: events,
		}
	}
	return rows
}

func makeHostMetricsCorpus(n int) []model.MetricPoint {
	rng := rand.New(rand.NewPCG(55, 1234))
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()
	names := []string{
		"system.cpu.time",
		"system.cpu.load_average.1m",
		"system.memory.usage",
		"system.disk.io",
		"system.filesystem.usage",
		"system.network.io",
		"http.server.duration",
	}
	states := []string{"user", "system", "idle", "iowait"}
	buckets := []float64{5, 10, 25, 50, 100, 250, 500, 1000}

	rows := make([]model.MetricPoint, n)
	for i := 0; i < n; i++ {
		ts := baseTS + int64(i/7)*30*int64(time.Second)
		name := names[i%len(names)]
		kind := model.MetricKindGauge
		val := 10.0 + rng.Float64()*90.0
		var count uint64
		var sum float64
		var b []float64
		var bc []uint64
		switch name {
		case "system.cpu.time", "system.disk.io", "system.network.io":
			kind = model.MetricKindCounter
			val = float64(1000 + i*17)
		case "http.server.duration":
			kind = model.MetricKindHistogram
			b = buckets
			bc = []uint64{10, 25, 40, 30, 15, 5, 2, 1}
			count = 128
			sum = 4210.5
		}
		rows[i] = model.MetricPoint{
			TenantID:     "acme-prod",
			Seq:          uint64(i + 1),
			Timestamp:    ts,
			Name:         name,
			Kind:         kind,
			Value:        val,
			Count:        count,
			Sum:          sum,
			Buckets:      b,
			BucketCounts: bc,
			Service:      "otelcol-hostmetrics",
			Host:         "acme-siem-node",
			Attrs: map[string]string{
				"host.name": "acme-siem-node",
				"state":     states[i%len(states)],
				"device":    fmt.Sprintf("nvme%dn1", i%2),
			},
		}
	}
	return rows
}

func benchLogCorpus(b *testing.B, name string, rows []model.LogRecord, level int) {
	b.Run(name+"/Write", func(b *testing.B) {
		ctx := context.Background()
		eng, local, _, _ := newCorpusBenchEngine(b)
		var lastPq, lastIdx, rawB int64
		for i := range rows {
			rawB += storage.EstimateRawLogBytes(&rows[i])
		}
		b.SetBytes(rawB)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			seg, err := eng.WriteLogSegment(ctx, "acme-prod", level, rows)
			if err != nil {
				b.Fatalf("WriteLogSegment: %v", err)
			}
			if i == b.N-1 {
				_, lastIdx, _ = local.Get(ctx, seg.IndexKey)
				_, lastPq, _ = local.Get(ctx, seg.ObjectKey)
				rawB = seg.RawBytes
			}
		}
		totalB := lastPq + lastIdx
		b.ReportMetric(float64(rawB), "raw_B")
		b.ReportMetric(float64(lastPq), "parquet_B")
		b.ReportMetric(float64(lastIdx), "sbidx_B")
		b.ReportMetric(float64(totalB), "total_B")
		if totalB > 0 {
			b.ReportMetric(float64(rawB)/float64(totalB), "ratio")
		}
	})

	b.Run(name+"/ScanFull", func(b *testing.B) {
		ctx := context.Background()
		eng, _, _, _ := newCorpusBenchEngine(b)
		seg, err := eng.WriteLogSegment(ctx, "acme-prod", level, rows)
		if err != nil {
			b.Fatalf("WriteLogSegment: %v", err)
		}
		b.SetBytes(seg.RawBytes)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			var count int
			_, _, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{}, func(r model.LogRecord) bool {
				count++
				return true
			})
			if err != nil || count != len(rows) {
				b.Fatalf("ScanLogs count=%d want=%d err=%v", count, len(rows), err)
			}
		}
	})
}

func newCorpusBenchEngine(b *testing.B) (*storage.Engine, storage.BlobStore, any, string) {
	b.Helper()
	eng, _, dir := newBenchEngine(b)
	local, err := storage.NewLocalFSStore(dir)
	if err != nil {
		b.Fatalf("NewLocalFSStore: %v", err)
	}
	return eng, local, nil, dir
}

func BenchmarkCorpus(b *testing.B) {
	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	benchLogCorpus(b, "waf_L0_4096", makeWAFLogCorpus(4096, rand.New(rand.NewPCG(1, 2)), baseTS, 1), 0)
	benchLogCorpus(b, "vpcflow_L0_4096", makeVPCFlowCorpus(4096, rand.New(rand.NewPCG(3, 4)), baseTS, 1), 0)
	benchLogCorpus(b, "ecs_L0_4096", makeECSCorpus(4096, rand.New(rand.NewPCG(5, 6)), baseTS, 1), 0)
	benchLogCorpus(b, "cloudtrail_L0_4096", makeCloudTrailCorpus(4096, rand.New(rand.NewPCG(7, 8)), baseTS, 1), 0)
	benchLogCorpus(b, "mixed_acme_L0_4096", makeMixedAcmeCorpus(4096), 0)
	benchLogCorpus(b, "mixed_acme_L1_65536", makeMixedAcmeCorpus(65536), 1)
	benchLogCorpus(b, "mixed_acme_L2_65536", makeMixedAcmeCorpus(65536), 2)
	benchLogCorpus(b, "otlp_random_ids_L0_4096", makeOTLPRandomIDsCorpus(4096), 0)

	spanRows := makeCorpusSpans(4096)
	b.Run("spans_L0_4096/Write", func(b *testing.B) {
		ctx := context.Background()
		eng, local, _, _ := newCorpusBenchEngine(b)
		var lastPq, lastIdx, rawB int64
		for i := range spanRows {
			rawB += storage.EstimateRawSpanBytes(&spanRows[i])
		}
		b.SetBytes(rawB)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			seg, err := eng.WriteSpanSegment(ctx, "acme-prod", 0, spanRows)
			if err != nil {
				b.Fatalf("WriteSpanSegment: %v", err)
			}
			if i == b.N-1 {
				_, lastIdx, _ = local.Get(ctx, seg.IndexKey)
				_, lastPq, _ = local.Get(ctx, seg.ObjectKey)
				rawB = seg.RawBytes
			}
		}
		totalB := lastPq + lastIdx
		b.ReportMetric(float64(rawB), "raw_B")
		b.ReportMetric(float64(lastPq), "parquet_B")
		b.ReportMetric(float64(lastIdx), "sbidx_B")
		b.ReportMetric(float64(totalB), "total_B")
		if totalB > 0 {
			b.ReportMetric(float64(rawB)/float64(totalB), "ratio")
		}
	})
	b.Run("spans_L0_4096/ScanFull", func(b *testing.B) {
		ctx := context.Background()
		eng, _, _, _ := newCorpusBenchEngine(b)
		seg, err := eng.WriteSpanSegment(ctx, "acme-prod", 0, spanRows)
		if err != nil {
			b.Fatalf("WriteSpanSegment: %v", err)
		}
		b.SetBytes(seg.RawBytes)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			var count int
			_, _, err := eng.ScanSpans(ctx, *seg, storage.ScanOptions{}, func(r model.SpanRecord) bool {
				count++
				return true
			})
			if err != nil || count != len(spanRows) {
				b.Fatalf("ScanSpans count=%d err=%v", count, err)
			}
		}
	})

	metricRows := makeHostMetricsCorpus(4096)
	b.Run("hostmetrics_L0_4096/Write", func(b *testing.B) {
		ctx := context.Background()
		eng, local, _, _ := newCorpusBenchEngine(b)
		var lastPq, lastIdx, rawB int64
		for i := range metricRows {
			rawB += storage.EstimateRawMetricBytes(&metricRows[i])
		}
		b.SetBytes(rawB)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			seg, err := eng.WriteMetricSegment(ctx, "acme-prod", 0, metricRows)
			if err != nil {
				b.Fatalf("WriteMetricSegment: %v", err)
			}
			if i == b.N-1 {
				_, lastIdx, _ = local.Get(ctx, seg.IndexKey)
				_, lastPq, _ = local.Get(ctx, seg.ObjectKey)
				rawB = seg.RawBytes
			}
		}
		totalB := lastPq + lastIdx
		b.ReportMetric(float64(rawB), "raw_B")
		b.ReportMetric(float64(lastPq), "parquet_B")
		b.ReportMetric(float64(lastIdx), "sbidx_B")
		b.ReportMetric(float64(totalB), "total_B")
		if totalB > 0 {
			b.ReportMetric(float64(rawB)/float64(totalB), "ratio")
		}
	})
	b.Run("hostmetrics_L0_4096/ScanFull", func(b *testing.B) {
		ctx := context.Background()
		eng, _, _, _ := newCorpusBenchEngine(b)
		seg, err := eng.WriteMetricSegment(ctx, "acme-prod", 0, metricRows)
		if err != nil {
			b.Fatalf("WriteMetricSegment: %v", err)
		}
		b.SetBytes(seg.RawBytes)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			var count int
			_, _, err := eng.ScanMetrics(ctx, *seg, storage.ScanOptions{}, func(r model.MetricPoint) bool {
				count++
				return true
			})
			if err != nil || count != len(metricRows) {
				b.Fatalf("ScanMetrics count=%d err=%v", count, err)
			}
		}
	})
}

func TestCorpusRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	local, err := storage.NewLocalFSStore(filepath.Join(tmp, "blobs"))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = ms.Close() })
	eng := storage.NewEngine(local, ms, config.Default())

	baseTS := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	checkLogs := func(name string, rows []model.LogRecord, level int) {
		t.Helper()
		seg, err := eng.WriteLogSegment(ctx, "acme-prod", level, rows)
		if err != nil {
			t.Fatalf("%s WriteLogSegment(L%d): %v", name, level, err)
		}
		got := make([]model.LogRecord, 0, len(rows))
		scanned, pruned, err := eng.ScanLogs(ctx, *seg, storage.ScanOptions{}, func(r model.LogRecord) bool {
			got = append(got, r)
			return true
		})
		if err != nil || pruned || scanned != int64(len(rows)) || len(got) != len(rows) {
			t.Fatalf("%s ScanLogs(L%d): scanned=%d want=%d pruned=%v gotLen=%d err=%v", name, level, scanned, len(rows), pruned, len(got), err)
		}
		want := make([]model.LogRecord, len(rows))
		copy(want, rows)
		sort.Slice(want, func(i, j int) bool {
			if want[i].Timestamp != want[j].Timestamp {
				return want[i].Timestamp < want[j].Timestamp
			}
			return want[i].Seq < want[j].Seq
		})
		sort.Slice(got, func(i, j int) bool {
			if got[i].Timestamp != got[j].Timestamp {
				return got[i].Timestamp < got[j].Timestamp
			}
			return got[i].Seq < got[j].Seq
		})
		for i := range want {
			if !reflect.DeepEqual(got[i], want[i]) {
				t.Fatalf("%s(L%d) row %d mismatch:\ngot:  %+v\nwant: %+v", name, level, i, got[i], want[i])
			}
		}
	}

	checkLogs("waf", makeWAFLogCorpus(512, rand.New(rand.NewPCG(1, 2)), baseTS, 1), 0)
	checkLogs("vpcflow", makeVPCFlowCorpus(512, rand.New(rand.NewPCG(3, 4)), baseTS, 1), 0)
	checkLogs("ecs", makeECSCorpus(512, rand.New(rand.NewPCG(5, 6)), baseTS, 1), 0)
	checkLogs("cloudtrail", makeCloudTrailCorpus(512, rand.New(rand.NewPCG(7, 8)), baseTS, 1), 0)
	checkLogs("mixed_acme", makeMixedAcmeCorpus(512), 0)
	checkLogs("mixed_acme", makeMixedAcmeCorpus(512), 1)
	checkLogs("mixed_acme", makeMixedAcmeCorpus(512), 2)
	checkLogs("otlp_random_ids", makeOTLPRandomIDsCorpus(512), 0)

	// Spans round-trip
	spanRows := makeCorpusSpans(512)
	spanSeg, err := eng.WriteSpanSegment(ctx, "acme-prod", 0, spanRows)
	if err != nil {
		t.Fatalf("spans WriteSpanSegment: %v", err)
	}
	var gotSpans []model.SpanRecord
	scanned, pruned, err := eng.ScanSpans(ctx, *spanSeg, storage.ScanOptions{}, func(r model.SpanRecord) bool {
		gotSpans = append(gotSpans, r)
		return true
	})
	if err != nil || pruned || scanned != int64(len(spanRows)) || len(gotSpans) != len(spanRows) {
		t.Fatalf("spans ScanSpans: scanned=%d pruned=%v gotLen=%d err=%v", scanned, pruned, len(gotSpans), err)
	}
	for i := range spanRows {
		if !reflect.DeepEqual(gotSpans[i], spanRows[i]) {
			t.Fatalf("spans row %d mismatch:\ngot:  %+v\nwant: %+v", i, gotSpans[i], spanRows[i])
		}
	}

	// HostMetrics round-trip
	metricRows := makeHostMetricsCorpus(512)
	metricSeg, err := eng.WriteMetricSegment(ctx, "acme-prod", 0, metricRows)
	if err != nil {
		t.Fatalf("hostmetrics WriteMetricSegment: %v", err)
	}
	var gotMetrics []model.MetricPoint
	scanned, pruned, err = eng.ScanMetrics(ctx, *metricSeg, storage.ScanOptions{}, func(r model.MetricPoint) bool {
		gotMetrics = append(gotMetrics, r)
		return true
	})
	if err != nil || pruned || scanned != int64(len(metricRows)) || len(gotMetrics) != len(metricRows) {
		t.Fatalf("hostmetrics ScanMetrics: scanned=%d pruned=%v gotLen=%d err=%v", scanned, pruned, len(gotMetrics), err)
	}
	for i := range metricRows {
		if !reflect.DeepEqual(gotMetrics[i], metricRows[i]) {
			t.Fatalf("hostmetrics row %d mismatch:\ngot:  %+v\nwant: %+v", i, gotMetrics[i], metricRows[i])
		}
	}
}
