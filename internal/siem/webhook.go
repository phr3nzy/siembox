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
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

// ErrBlockedWebhookIP is returned when an outbound webhook resolves to a forbidden private, loopback, or metadata IP.
var ErrBlockedWebhookIP = errors.New("siem: webhook target resolves to blocked private/loopback/link-local IP")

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
		"fe80::/10",          // IPv6 Link-local
		"fc00::/7",           // IPv6 Unique Local Address (ULA)
		"ff00::/8",           // IPv6 Multicast
		"100::/64",           // Discard-Only (RFC6666)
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

// WebhookDispatcher delivers HMAC-SHA256 signed webhook payloads over a DNS-pinning SSRF-safe HTTP transport.
type WebhookDispatcher struct {
	allowPrivate bool
	client       *http.Client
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
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("siem: webhook HTTP redirects are disallowed")
			},
		},
	}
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Siembox-Webhook/1.0")
	if secret != "" {
		req.Header.Set("X-Siembox-Signature", ComputeWebhookSignature(secret, body))
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("siem: webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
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
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return errors.New("siem: webhook url missing hostname")
	}
	if !allowPrivate {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || host == "metadata.google.internal" || host == "metadata" {
			return fmt.Errorf("%w: %s", ErrBlockedWebhookIP, host)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if isBlockedWebhookIP(ip) {
				return fmt.Errorf("%w: %s", ErrBlockedWebhookIP, host)
			}
		}
	}
	return nil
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(target.URL), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Siembox-Webhook/1.6")
	req.Header.Set("X-Siembox-Event", eventType)
	if signHMAC {
		req.Header.Set("X-Siembox-Signature", ComputeWebhookSignature(target.Secret, body))
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("siem: webhook returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}
