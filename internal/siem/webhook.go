package siem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

// ErrBlockedWebhookIP is returned when an outbound webhook resolves to a forbidden private, loopback, or metadata IP.
var ErrBlockedWebhookIP = errors.New("siem: webhook target resolves to blocked private/loopback/link-local IP")

// ErrWebhookCircuitOpen is returned when a webhook target has tripped its per-target circuit breaker.
var ErrWebhookCircuitOpen = errors.New("siem: webhook circuit breaker open")

const (
	webhookWorkerCount        = 4
	webhookQueueSize          = 256
	webhookMaxRetries         = 2
	webhookRetryBaseDelay     = 50 * time.Millisecond
	webhookCBFailureThreshold = 5
	webhookCBCooldown         = 60 * time.Second
	maxWebhookCBEntries       = 4096
)

var blockedWebhookPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",          // This-host / unspecified IPv4
		"10.0.0.0/8",         // RFC1918
		"100.64.0.0/10",      // CGNAT (RFC6598)
		"127.0.0.0/8",        // IPv4 Loopback
		"169.254.0.0/16",     // IPv4 Link-local & Cloud IMDS (AWS/GCP/Azure)
		"172.16.0.0/12",      // RFC1918
		"192.168.0.0/16",     // RFC1918
		"224.0.0.0/4",        // IPv4 Multicast
		"240.0.0.0/4",        // Reserved / Broadcast
		"::/128",             // IPv6 Unspecified
		"::1/128",            // IPv6 Loopback
		"64:ff9b::/96",       // NAT64 Well-Known Prefix (RFC6052)
		"fe80::/10",          // IPv6 Link-local
		"fc00::/7",           // IPv6 Unique Local Address (ULA)
		"ff00::/8",           // IPv6 Multicast
		"100::/64",           // Discard-Only (RFC6666)
		"198.18.0.0/15",      // Benchmarking (RFC2544)
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			panic(err)
		}
		out = append(out, p)
	}
	return out
}()

// WebhookTarget configures a signed outbound alert endpoint for a tenant.
type WebhookTarget struct {
	ID          string `json:"id"`
	URL         string `json:"url"`
	Secret      string `json:"-"`
	MinSeverity string `json:"min_severity,omitempty"`
}

type circuitState struct {
	failures  int
	openUntil time.Time
}

type webhookJob struct {
	ctx       context.Context
	isEvent   bool
	targetURL string
	secret    string
	payload   any
	eventType string
	hook      model.AlertWebhook
}

// WebhookDispatcher delivers HMAC-SHA256 signed webhook payloads over a DNS-pinning SSRF-safe HTTP transport
// with a bounded 4-worker pool, exponential retries, per-webhook circuit breaker, and clean shutdown drain.
type WebhookDispatcher struct {
	allowPrivate bool
	client       *http.Client

	cbMu     sync.Mutex
	cbStates map[string]*circuitState
	nowFn    func() time.Time

	workersOnce sync.Once
	jobCh       chan webhookJob
	wg          sync.WaitGroup
	closeMu     sync.RWMutex
	closed      bool
}

// NewSafeWebhookClient constructs a WebhookDispatcher with DNS-pinning DialContext and SSRF IP range enforcement.
func NewSafeWebhookClient(allowPrivate bool, timeout time.Duration) *WebhookDispatcher {
	return NewSafeWebhookClientWithResolver(allowPrivate, timeout, nil)
}

// NewSafeWebhookClientWithResolver constructs a WebhookDispatcher with a custom host-lookup hook for deterministic testing.
func NewSafeWebhookClientWithResolver(
	allowPrivate bool,
	timeout time.Duration,
	lookupHost func(ctx context.Context, host string) ([]string, error),
) *WebhookDispatcher {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	baseDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	resolver := net.DefaultResolver

	dialCtx := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("siem: invalid webhook address %q: %w", addr, err)
		}

		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip.Unmap()}
		} else if lookupHost != nil {
			rawIPs, err := lookupHost(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("siem: resolve webhook host %q: %w", host, err)
			}
			for _, s := range rawIPs {
				parsed, err := netip.ParseAddr(strings.TrimSpace(s))
				if err != nil {
					return nil, fmt.Errorf("siem: invalid resolved IP %q for %q: %w", s, host, err)
				}
				addrs = append(addrs, parsed.Unmap())
			}
		} else {
			resolved, err := resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("siem: resolve webhook host %q: %w", host, err)
			}
			for _, ip := range resolved {
				addrs = append(addrs, ip.Unmap())
			}
		}

		if len(addrs) == 0 {
			return nil, fmt.Errorf("siem: webhook host %q resolved to zero IPs", host)
		}

		if !allowPrivate {
			for _, ip := range addrs {
				if isBlockedWebhookIP(ip) {
					return nil, fmt.Errorf("%w: %s (%s)", ErrBlockedWebhookIP, host, ip.String())
				}
			}
		}

		// Pin directly to the verified IP literal so OS DNS is never queried a second time (defeats DNS rebinding).
		var lastErr error
		for _, ip := range addrs {
			pinnedTarget := net.JoinHostPort(ip.String(), port)
			conn, err := baseDialer.DialContext(ctx, network, pinnedTarget)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	transport := &http.Transport{
		Proxy:                 nil, // Ignore ambient HTTP_PROXY to prevent proxy-pivot SSRF
		DialContext:           dialCtx,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
	}

	return &WebhookDispatcher{
		allowPrivate: allowPrivate,
		cbStates:     make(map[string]*circuitState),
		nowFn:        time.Now,
		jobCh:        make(chan webhookJob, webhookQueueSize),
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("siem: webhook HTTP redirects are disallowed")
			},
		},
	}
}

func (w *WebhookDispatcher) startWorkers() {
	for i := 0; i < webhookWorkerCount; i++ {
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			for job := range w.jobCh {
				ctx := job.ctx
				if ctx == nil {
					ctx = context.Background()
				}
				if job.isEvent {
					_, _ = w.DispatchEvent(ctx, job.hook, job.eventType, job.payload)
				} else {
					_ = w.Send(ctx, job.targetURL, job.secret, job.payload)
				}
			}
		}()
	}
}

// EnqueueSignal submits a SecuritySignal delivery job to the bounded 4-worker pool, returning false if full or closed.
func (w *WebhookDispatcher) EnqueueSignal(ctx context.Context, targetURL, secret string, sig model.SecuritySignal) bool {
	if w == nil || w.client == nil {
		return false
	}
	w.closeMu.RLock()
	defer w.closeMu.RUnlock()
	if w.closed {
		return false
	}
	w.workersOnce.Do(w.startWorkers)
	jobCtx := context.Background()
	if ctx != nil {
		jobCtx = context.WithoutCancel(ctx)
	}
	select {
	case w.jobCh <- webhookJob{ctx: jobCtx, targetURL: targetURL, secret: secret, payload: sig}:
		return true
	default:
		return false
	}
}

// EnqueueEvent submits an AlertWebhook event delivery job to the bounded 4-worker pool, returning false if full or closed.
func (w *WebhookDispatcher) EnqueueEvent(ctx context.Context, target model.AlertWebhook, eventType string, payload any) bool {
	if w == nil || w.client == nil {
		return false
	}
	w.closeMu.RLock()
	defer w.closeMu.RUnlock()
	if w.closed {
		return false
	}
	w.workersOnce.Do(w.startWorkers)
	jobCtx := context.Background()
	if ctx != nil {
		jobCtx = context.WithoutCancel(ctx)
	}
	select {
	case w.jobCh <- webhookJob{ctx: jobCtx, isEvent: true, hook: target, eventType: eventType, payload: payload}:
		return true
	default:
		return false
	}
}

// Close closes the worker queue and drains all queued and in-flight webhook deliveries cleanly.
func (w *WebhookDispatcher) Close() {
	if w == nil {
		return
	}
	w.closeMu.Lock()
	if w.closed {
		w.closeMu.Unlock()
		return
	}
	w.closed = true
	close(w.jobCh)
	w.closeMu.Unlock()
	w.wg.Wait()
}

func (w *WebhookDispatcher) allowCircuit(targetURL string) error {
	key := strings.TrimSpace(targetURL)
	if key == "" {
		return nil
	}
	now := w.nowFn()
	w.cbMu.Lock()
	defer w.cbMu.Unlock()
	if st, ok := w.cbStates[key]; ok && !st.openUntil.IsZero() && now.Before(st.openUntil) {
		return fmt.Errorf("%w: %s", ErrWebhookCircuitOpen, key)
	}
	return nil
}

func (w *WebhookDispatcher) recordCircuitSuccess(targetURL string) {
	key := strings.TrimSpace(targetURL)
	if key == "" {
		return
	}
	w.cbMu.Lock()
	if st, ok := w.cbStates[key]; ok {
		st.failures = 0
		st.openUntil = time.Time{}
	}
	w.cbMu.Unlock()
}

func (w *WebhookDispatcher) recordCircuitFailure(targetURL string) {
	key := strings.TrimSpace(targetURL)
	if key == "" {
		return
	}
	now := w.nowFn()
	w.cbMu.Lock()
	defer w.cbMu.Unlock()
	if len(w.cbStates) >= maxWebhookCBEntries {
		for k, st := range w.cbStates {
			if st.failures == 0 || (!st.openUntil.IsZero() && !now.Before(st.openUntil)) {
				delete(w.cbStates, k)
			}
		}
	}
	st, ok := w.cbStates[key]
	if !ok {
		st = &circuitState{}
		w.cbStates[key] = st
	}
	st.failures++
	if st.failures >= webhookCBFailureThreshold {
		st.openUntil = now.Add(webhookCBCooldown)
	}
}

func shouldRetryWebhook(statusCode int, err error) bool {
	if err != nil {
		if errors.Is(err, ErrBlockedWebhookIP) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false
		}
		return true
	}
	return statusCode == http.StatusTooManyRequests || statusCode >= 500
}

func (w *WebhookDispatcher) doRequestWithRetry(ctx context.Context, targetURL string, buildReq func() (*http.Request, error)) (int, error) {
	if err := w.allowCircuit(targetURL); err != nil {
		return 0, err
	}
	var (
		lastCode int
		lastErr  error
	)
	for attempt := 0; attempt <= webhookMaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		req, err := buildReq()
		if err != nil {
			return 0, err
		}
		resp, doErr := w.client.Do(req)
		if doErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			lastCode = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				w.recordCircuitSuccess(targetURL)
				return resp.StatusCode, nil
			}
			lastErr = fmt.Errorf("siem: webhook returned HTTP %d", resp.StatusCode)
		} else {
			lastCode = 0
			lastErr = doErr
		}

		if attempt < webhookMaxRetries && shouldRetryWebhook(lastCode, doErr) {
			delay := webhookRetryBaseDelay << attempt
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return lastCode, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		break
	}
	if !errors.Is(lastErr, ErrBlockedWebhookIP) {
		w.recordCircuitFailure(targetURL)
	}
	return lastCode, lastErr
}

func isBlockedWebhookIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() ||
		ip.IsUnspecified() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() {
		return true
	}
	for _, pfx := range blockedWebhookPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// ComputeWebhookSignature returns "sha256=<hex>" for body signed with secret.
func ComputeWebhookSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature verifies an X-Siembox-Signature header value in constant time.
func VerifyWebhookSignature(secret string, body []byte, headerVal string) bool {
	if secret == "" || !strings.HasPrefix(headerVal, "sha256=") {
		return false
	}
	gotHex := strings.TrimPrefix(headerVal, "sha256=")
	gotBytes, err := hex.DecodeString(gotHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(gotBytes, mac.Sum(nil))
}

// Send marshals payload (unless already []byte), signs it with HMAC-SHA256, and POSTs to targetURL.
func (w *WebhookDispatcher) Send(ctx context.Context, targetURL string, secret string, payload any) error {
	if w == nil || w.client == nil {
		return errors.New("siem: nil webhook dispatcher")
	}
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return fmt.Errorf("siem: invalid webhook url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("siem: unsupported webhook scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("siem: webhook url missing host")
	}

	var body []byte
	if raw, ok := payload.([]byte); ok {
		body = raw
	} else {
		body, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("siem: marshal webhook payload: %w", err)
		}
	}

	_, err = w.doRequestWithRetry(ctx, u.String(), func() (*http.Request, error) {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Siembox-Webhook/1.0")
		if secret != "" {
			req.Header.Set("X-Siembox-Signature", ComputeWebhookSignature(secret, body))
		}
		return req, nil
	})
	return err
}

// SendSignal delivers a SecuritySignal to targetURL signed with secret.
func (w *WebhookDispatcher) SendSignal(ctx context.Context, targetURL, secret string, sig model.SecuritySignal) error {
	return w.Send(ctx, targetURL, secret, sig)
}

// ValidateWebhookURL validates webhook scheme, host, and SSRF IP/hostname policy at configuration time.
func ValidateWebhookURL(rawURL string, allowPrivate bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("siem: invalid webhook url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("siem: unsupported webhook scheme %q (expected http or https)", u.Scheme)
	}
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return errors.New("siem: webhook url missing hostname")
	}
	if !allowPrivate {
		if host == "localhost" ||
			strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".internal") ||
			host == "metadata.google.internal" ||
			host == "metadata" {
			return fmt.Errorf("%w: %s", ErrBlockedWebhookIP, host)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if isBlockedWebhookIP(ip) {
				return fmt.Errorf("%w: %s", ErrBlockedWebhookIP, host)
			}
		} else if isObfuscatedNumericIP(host) {
			return fmt.Errorf("%w: %s", ErrBlockedWebhookIP, host)
		}
	}
	return nil
}

func isObfuscatedNumericIP(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		if strings.HasPrefix(part, "0x") {
			if len(part) == 2 {
				return false
			}
			for i := 2; i < len(part); i++ {
				c := part[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					return false
				}
			}
			continue
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
	}
	return true
}

// MaskWebhookURL redacts bearer path tokens (Slack/Discord), userinfo, and query values for safe API display.
func MaskWebhookURL(provider, rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "***"
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			q.Set(k, "***")
		}
		u.RawQuery = q.Encode()
	}
	hostLower := strings.ToLower(u.Hostname())
	prov := strings.ToLower(strings.TrimSpace(provider))
	rawSegs := strings.Split(strings.Trim(u.Path, "/"), "/")
	segs := make([]string, 0, len(rawSegs))
	for _, s := range rawSegs {
		if s != "" {
			segs = append(segs, s)
		}
	}
	switch {
	case prov == model.WebhookProviderSlack || strings.Contains(hostLower, "slack.com"):
		if len(segs) >= 4 && segs[0] == "services" {
			// Slack format: /services/T.../B.../<secret_token> (mask index 3 and any trailing segments)
			for i := 3; i < len(segs); i++ {
				segs[i] = "***"
			}
			u.Path = "/" + strings.Join(segs, "/")
		} else if len(segs) >= 2 {
			segs[len(segs)-1] = "***"
			u.Path = "/" + strings.Join(segs, "/")
		}
	case prov == model.WebhookProviderDiscord || strings.Contains(hostLower, "discord.com") || strings.Contains(hostLower, "discordapp.com"):
		if len(segs) >= 4 && segs[0] == "api" && segs[1] == "webhooks" {
			// Discord format: /api/webhooks/<id>/<token>[/slack|/github] -> always mask index 3 (<token>)
			segs[3] = "***"
			u.Path = "/" + strings.Join(segs, "/")
		} else if len(segs) >= 2 {
			segs[len(segs)-1] = "***"
			u.Path = "/" + strings.Join(segs, "/")
		}
	}
	out := u.Scheme + "://" + u.Host + u.Path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

type webhookSummary struct {
	Title    string
	Severity string
	Detail   string
	DedupKey string
	Fields   []struct{ Name, Value string }
}

func summarizeWebhookPayload(eventType string, payload any) webhookSummary {
	sum := webhookSummary{
		Title:    fmt.Sprintf("Siembox Alert (%s)", eventType),
		Severity: "high",
		DedupKey: "siembox-" + eventType,
	}
	switch v := payload.(type) {
	case model.AttackStory:
		sum.Title = v.Title
		sum.Severity = firstNonEmptyStr(v.Severity, "high")
		sum.DedupKey = "story:" + v.ID
		sum.Detail = fmt.Sprintf("Actor: %s | Services: %s | Signals: %d | MITRE: %s",
			firstNonEmptyStr(v.PrimaryActor, "n/a"),
			strings.Join(v.AffectedServices, ", "),
			v.SignalCount,
			strings.Join(v.MITRETactics, " -> "),
		)
		sum.Fields = []struct{ Name, Value string }{
			{"Severity", strings.ToUpper(sum.Severity)},
			{"Primary Actor", firstNonEmptyStr(v.PrimaryActor, "—")},
			{"Affected Services", firstNonEmptyStr(strings.Join(v.AffectedServices, ", "), "—")},
			{"MITRE Kill Chain", firstNonEmptyStr(strings.Join(v.MITRETactics, " -> "), "—")},
		}
	case *model.AttackStory:
		if v != nil {
			return summarizeWebhookPayload(eventType, *v)
		}
	case model.SecuritySignal:
		sum.Title = firstNonEmptyStr(v.RuleTitle, v.RuleID)
		sum.Severity = firstNonEmptyStr(v.Severity, "high")
		sum.DedupKey = firstNonEmptyStr(v.DedupKey, "signal:"+v.ID)
		sum.Detail = firstNonEmptyStr(v.Summary, v.RuleTitle)
		sum.Fields = []struct{ Name, Value string }{
			{"Severity", strings.ToUpper(sum.Severity)},
			{"Rule", v.RuleID},
			{"Entity", strings.Trim(v.EntityType+":"+v.EntityID, ":")},
		}
	case model.ScanRun:
		sum.Title = fmt.Sprintf("CI Security Gate Failed (%s on %s)", v.Scanner, firstNonEmptyStr(v.Repo, v.Target))
		sum.Severity = "critical"
		sum.DedupKey = "scan:" + v.ID
		sum.Detail = fmt.Sprintf("%d critical, %d high, %d secrets (%d total findings)", v.CriticalCount, v.HighCount, v.SecretCount, v.TotalFindings)
		sum.Fields = []struct{ Name, Value string }{
			{"Scanner", v.Scanner},
			{"Target", firstNonEmptyStr(v.Repo, v.Target)},
			{"Service", firstNonEmptyStr(v.Service, "—")},
			{"Critical / Secrets", fmt.Sprintf("%d / %d", v.CriticalCount, v.SecretCount)},
		}
	case map[string]any:
		if t, ok := v["title"].(string); ok && t != "" {
			sum.Title = t
		}
		if s, ok := v["severity"].(string); ok && s != "" {
			sum.Severity = s
		}
		if d, ok := v["detail"].(string); ok && d != "" {
			sum.Detail = d
		}
	}
	return sum
}

// DispatchEvent formats payload for target.Provider (slack, discord, pagerduty, generic) and delivers
// over the DNS-pinning SSRF-safe HTTP client, returning the HTTP status code and any error.
func (w *WebhookDispatcher) DispatchEvent(ctx context.Context, target model.AlertWebhook, eventType string, payload any) (int, error) {
	if w == nil || w.client == nil {
		return 0, errors.New("siem: nil webhook dispatcher")
	}
	if err := ValidateWebhookURL(target.URL, w.allowPrivate); err != nil {
		return 0, err
	}

	sum := summarizeWebhookPayload(eventType, payload)
	var (
		body      []byte
		err       error
		signHMAC  bool
	)

	switch strings.ToLower(strings.TrimSpace(target.Provider)) {
	case model.WebhookProviderSlack:
		fieldBlocks := make([]map[string]any, 0, len(sum.Fields))
		for _, f := range sum.Fields {
			fieldBlocks = append(fieldBlocks, map[string]any{
				"type": "mrkdwn",
				"text": fmt.Sprintf("*%s:*\n%s", f.Name, f.Value),
			})
		}
		blocks := []map[string]any{
			{
				"type": "header",
				"text": map[string]any{"type": "plain_text", "text": fmt.Sprintf("[%s] %s", strings.ToUpper(sum.Severity), sum.Title)},
			},
			{
				"type": "section",
				"text": map[string]any{"type": "mrkdwn", "text": firstNonEmptyStr(sum.Detail, sum.Title)},
			},
		}
		if len(fieldBlocks) > 0 {
			blocks = append(blocks, map[string]any{"type": "section", "fields": fieldBlocks})
		}
		body, err = json.Marshal(map[string]any{
			"text":   fmt.Sprintf("[Siembox %s] %s — %s", strings.ToUpper(sum.Severity), sum.Title, sum.Detail),
			"blocks": blocks,
		})

	case model.WebhookProviderDiscord:
		color := 0xf59e0b
		switch strings.ToLower(sum.Severity) {
		case "critical":
			color = 0xef4444
		case "high":
			color = 0xf97316
		case "low":
			color = 0x3b82f6
		}
		embedFields := make([]map[string]any, 0, len(sum.Fields))
		for _, f := range sum.Fields {
			embedFields = append(embedFields, map[string]any{
				"name":   f.Name,
				"value":  firstNonEmptyStr(f.Value, "—"),
				"inline": true,
			})
		}
		body, err = json.Marshal(map[string]any{
			"username": "Siembox Virtual Commander",
			"embeds": []map[string]any{{
				"title":       fmt.Sprintf("[%s] %s", strings.ToUpper(sum.Severity), sum.Title),
				"description": sum.Detail,
				"color":       color,
				"fields":      embedFields,
				"timestamp":   time.Now().UTC().Format(time.RFC3339),
			}},
		})

	case model.WebhookProviderPagerDuty:
		pdSev := "warning"
		switch strings.ToLower(sum.Severity) {
		case "critical":
			pdSev = "critical"
		case "high":
			pdSev = "error"
		case "low":
			pdSev = "info"
		}
		body, err = json.Marshal(map[string]any{
			"routing_key":  target.Secret,
			"event_action": "trigger",
			"dedup_key":    sum.DedupKey,
			"payload": map[string]any{
				"summary":        fmt.Sprintf("[Siembox] %s", sum.Title),
				"source":         "siembox",
				"severity":       pdSev,
				"timestamp":      time.Now().UTC().Format(time.RFC3339),
				"custom_details": payload,
			},
		})

	default:
		signHMAC = target.Secret != ""
		body, err = json.Marshal(map[string]any{
			"event_type": eventType,
			"severity":   sum.Severity,
			"sent_at":    time.Now().UTC().Format(time.RFC3339),
			"data":       payload,
		})
	}
	if err != nil {
		return 0, fmt.Errorf("siem: marshal %s webhook payload: %w", target.Provider, err)
	}

	targetURL := strings.TrimSpace(target.URL)
	return w.doRequestWithRetry(ctx, targetURL, func() (*http.Request, error) {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Siembox-Webhook/1.6")
		req.Header.Set("X-Siembox-Event", eventType)
		if signHMAC {
			req.Header.Set("X-Siembox-Signature", ComputeWebhookSignature(target.Secret, body))
		}
		return req, nil
	})
}
