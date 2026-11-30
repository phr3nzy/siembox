package siem_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/siem"
)

func TestWebhookProviderPayloadsSlackDiscordPagerDuty(t *testing.T) {
	// Verify MaskWebhookURL masks bearer segments for Slack, Discord, and query tokens.
	if got := siem.MaskWebhookURL(model.WebhookProviderSlack, "https://hooks.slack.com/services/T12345/B67890/SuperSecretToken"); got != "https://hooks.slack.com/services/T12345/B67890/***" {
		t.Fatalf("unexpected masked Slack URL: %q", got)
	}
	if got := siem.MaskWebhookURL(model.WebhookProviderDiscord, "https://discord.com/api/webhooks/123456789/SecretDiscordToken"); got != "https://discord.com/api/webhooks/123456789/***" {
		t.Fatalf("unexpected masked Discord URL: %q", got)
	}
	if got := siem.MaskWebhookURL(model.WebhookProviderGeneric, "https://alerts.acme.io/hook?token=abc123&env=prod"); strings.Contains(got, "abc123") {
		t.Fatalf("query token leaked in masked generic URL: %q", got)
	}

	// Verify ValidateWebhookURL blocks private/loopback/IMDS targets when allowPrivate=false.
	for _, blocked := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:9999/hook",
		"http://localhost:8080/hook",
		"http://10.0.0.5/hook",
		"http://192.168.1.10/hook",
	} {
		if err := siem.ValidateWebhookURL(blocked, false); err == nil {
			t.Fatalf("expected SSRF validation error for %q when allowPrivate=false", blocked)
		}
	}

	var lastBody []byte
	var lastSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastSig = r.Header.Get("X-Siembox-Signature")
		lastBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	disp := siem.NewSafeWebhookClient(true, 5*time.Second)
	story := model.AttackStory{
		ID:               "story-1",
		Title:            "Next.js Middleware Bypass -> RDS Egress",
		Severity:         "critical",
		PrimaryActor:     "ip:198.51.100.140",
		AffectedServices: []string{"b2b-platform-web", "b2b-platform-api"},
		MITRETactics:     []string{"TA0001", "TA0011"},
		SignalCount:      3,
	}

	// 1. Slack Block Kit
	code, err := disp.DispatchEvent(context.Background(), model.AlertWebhook{
		Provider: model.WebhookProviderSlack,
		URL:      srv.URL,
	}, "attack_story", story)
	if err != nil || code != 200 {
		t.Fatalf("Slack dispatch: code=%d err=%v", code, err)
	}
	var slackObj map[string]any
	if err := json.Unmarshal(lastBody, &slackObj); err != nil || slackObj["blocks"] == nil {
		t.Fatalf("expected Slack Block Kit payload, got %s", string(lastBody))
	}

	// 2. Discord Embed
	code, err = disp.DispatchEvent(context.Background(), model.AlertWebhook{
		Provider: model.WebhookProviderDiscord,
		URL:      srv.URL,
	}, "attack_story", story)
	if err != nil || code != 200 {
		t.Fatalf("Discord dispatch: code=%d err=%v", code, err)
	}
	var discordObj map[string]any
	if err := json.Unmarshal(lastBody, &discordObj); err != nil || discordObj["embeds"] == nil {
		t.Fatalf("expected Discord embed payload, got %s", string(lastBody))
	}

	// 3. PagerDuty Events v2
	code, err = disp.DispatchEvent(context.Background(), model.AlertWebhook{
		Provider: model.WebhookProviderPagerDuty,
		URL:      srv.URL,
		Secret:   "pd-routing-key-123",
	}, "attack_story", story)
	if err != nil || code != 200 {
		t.Fatalf("PagerDuty dispatch: code=%d err=%v", code, err)
	}
	var pdObj map[string]any
	if err := json.Unmarshal(lastBody, &pdObj); err != nil || pdObj["routing_key"] != "pd-routing-key-123" || pdObj["event_action"] != "trigger" {
		t.Fatalf("expected PagerDuty Events v2 payload, got %s", string(lastBody))
	}

	// 4. Generic HMAC-SHA256 signed JSON
	code, err = disp.DispatchEvent(context.Background(), model.AlertWebhook{
		Provider: model.WebhookProviderGeneric,
		URL:      srv.URL,
		Secret:   "whsec-test-signing-key",
	}, "attack_story", story)
	if err != nil || code != 200 {
		t.Fatalf("Generic dispatch: code=%d err=%v", code, err)
	}
	if !siem.VerifyWebhookSignature("whsec-test-signing-key", lastBody, lastSig) {
		t.Fatalf("expected valid X-Siembox-Signature, got %q", lastSig)
	}
}

func TestMaskWebhookURLTrailingSlashAndDiscordSuffix(t *testing.T) {
	cases := []struct {
		provider string
		in       string
		want     string
		secret   string
	}{
		{
			provider: model.WebhookProviderSlack,
			in:       "https://hooks.slack.com/services/T12345/B67890/SuperSecretToken/",
			want:     "https://hooks.slack.com/services/T12345/B67890/***",
			secret:   "SuperSecretToken",
		},
		{
			provider: model.WebhookProviderDiscord,
			in:       "https://discord.com/api/webhooks/123456789/SuperSecretDiscordTok/slack",
			want:     "https://discord.com/api/webhooks/123456789/***/slack",
			secret:   "SuperSecretDiscordTok",
		},
		{
			provider: model.WebhookProviderDiscord,
			in:       "https://discord.com/api/webhooks/123456789/SuperSecretDiscordTok/",
			want:     "https://discord.com/api/webhooks/123456789/***",
			secret:   "SuperSecretDiscordTok",
		},
	}
	for _, tc := range cases {
		got := siem.MaskWebhookURL(tc.provider, tc.in)
		if strings.Contains(got, tc.secret) {
			t.Fatalf("SECURITY BUG: MaskWebhookURL(%s, %q) leaked raw token: %q", tc.provider, tc.in, got)
		}
		if got != tc.want {
			t.Fatalf("MaskWebhookURL(%s, %q) = %q, want %q", tc.provider, tc.in, got, tc.want)
		}
	}
}
