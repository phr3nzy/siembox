package integrations_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/phr3nzy/siembox/internal/integrations"
	"github.com/phr3nzy/siembox/internal/model"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func xmlResp(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Header:     http.Header{"Content-Type": []string{"application/xml"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestProviderDiscoveryClientsAndSSRFGuard(t *testing.T) {
	ctx := context.Background()

	// 1. SSRF Guard rejects private, loopback, link-local, metadata, and non-HTTP URLs.
	for _, badURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"http://10.0.0.5/api",
		"http://192.168.1.10",
		"http://localhost:9000",
		"http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd",
	} {
		if err := integrations.ValidateBaseURL(badURL, false); err == nil {
			t.Fatalf("expected SSRF rejection for %q, got nil", badURL)
		}
	}
	if err := integrations.ValidateBaseURL("https://git.acme.example", false); err != nil {
		t.Fatalf("expected public https URL to pass, got %v", err)
	}

	// 2. Mock HTTP transport exercising all 4 providers (GitHub, GitLab, AWS SigV4, Cloudflare).
	var seenAWSSig, seenAWSSessionTok bool
	mockClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			u := r.URL.String()
			switch {
			case strings.Contains(u, "api.github.com/orgs/acme/repos"):
				if r.Header.Get("Authorization") != "Bearer ghp_test_token" {
					return jsonResp(http.StatusUnauthorized, `{"message":"bad auth"}`), nil
				}
				return jsonResp(http.StatusOK, `[
					{"id":101,"full_name":"acme/commerce-mono","default_branch":"main","language":"TypeScript","html_url":"https://github.com/acme/commerce-mono","private":true}
				]`), nil

			case strings.Contains(u, "gitlab.com/api/v4/projects"):
				if r.Header.Get("PRIVATE-TOKEN") != "glpat-test-token" {
					return jsonResp(http.StatusUnauthorized, `{}`), nil
				}
				return jsonResp(http.StatusOK, `[
					{"id":202,"path_with_namespace":"acme/billing-worker","default_branch":"main","web_url":"https://gitlab.com/acme/billing-worker","visibility":"private"}
				]`), nil

			case strings.Contains(u, "ecs.eu-west-1.amazonaws.com"):
				if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIATEST/") {
					seenAWSSig = true
				}
				if r.Header.Get("X-Amz-Security-Token") == "sts-session-01" {
					seenAWSSessionTok = true
				}
				if strings.Contains(r.Header.Get("X-Amz-Target"), "ListClusters") {
					return jsonResp(http.StatusOK, `{"clusterArns":["arn:aws:ecs:eu-west-1:123456789012:cluster/acme-prod"]}`), nil
				}
				return jsonResp(http.StatusOK, `{"serviceArns":["arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-checkout-api"]}`), nil

			case strings.Contains(u, "rds.eu-west-1.amazonaws.com"):
				return xmlResp(http.StatusOK, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance>
					<DBInstanceIdentifier>orders-prod</DBInstanceIdentifier>
					<DBInstanceArn>arn:aws:rds:eu-west-1:123456789012:db:orders-prod</DBInstanceArn>
					<Engine>postgres</Engine>
					<Endpoint><Address>orders-prod.eu-west-1.rds.amazonaws.com</Address></Endpoint>
				</DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`), nil

			case strings.Contains(u, "elasticache.eu-west-1.amazonaws.com"):
				return xmlResp(http.StatusOK, `<DescribeCacheClustersResponse><DescribeCacheClustersResult><CacheClusters><CacheCluster>
					<CacheClusterId>session-cache</CacheClusterId>
					<ARN>arn:aws:elasticache:eu-west-1:123456789012:cluster:session-cache</ARN>
					<Engine>redis</Engine>
				</CacheCluster></CacheClusters></DescribeCacheClustersResult></DescribeCacheClustersResponse>`), nil

			case strings.Contains(u, "wafv2.eu-west-1.amazonaws.com"):
				return jsonResp(http.StatusOK, `{"WebACLs":[{"Name":"prod-api-waf","Id":"acl-1","ARN":"arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/prod-api-waf/acl-1"}]}`), nil

			case strings.Contains(u, "api.cloudflare.com/client/v4/zones"):
				return jsonResp(http.StatusOK, `{"success":true,"result":[{"id":"z1","name":"acme-shop.com","status":"active"}]}`), nil

			case strings.Contains(u, "api.cloudflare.com/client/v4/accounts/cf-acct-99/r2/buckets"):
				return jsonResp(http.StatusOK, `{"success":true,"result":{"buckets":[{"name":"siembox-cold-prod","location":"weur"}]}}`), nil

			case strings.Contains(u, "api.cloudflare.com/client/v4/accounts/cf-acct-99/k2/streams"):
				return jsonResp(http.StatusOK, `{"success":true,"result":[{"id":"k2-edge-logs","name":"k2-edge-logs"}]}`), nil

			default:
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil))}, nil
			}
		}),
	}

	disc := integrations.NewDiscovererWithClient(mockClient, false)

	// SSRF blocked even with mock client when custom base_url is private.
	if _, err := disc.Discover(ctx, model.Integration{
		Provider: model.IntegrationProviderGitHub,
		Config:   map[string]any{"base_url": "http://169.254.169.254"},
		Secrets:  map[string]string{"token": "ghp_test_token"},
	}); !errors.Is(err, integrations.ErrBlockedURL) {
		t.Fatalf("expected ErrBlockedURL for IMDS base_url, got %v", err)
	}

	// GitHub
	ghRes, err := disc.Discover(ctx, model.Integration{
		Provider: model.IntegrationProviderGitHub,
		Config:   map[string]any{"org": "acme"},
		Secrets:  map[string]string{"token": "ghp_test_token"},
	})
	if err != nil || len(ghRes.Resources) != 1 || ghRes.Resources[0].Name != "acme/commerce-mono" || !strings.Contains(ghRes.CISnippet, "siembox scan upload") {
		t.Fatalf("unexpected github discovery: %+v err=%v", ghRes, err)
	}

	// GitLab
	glRes, err := disc.Discover(ctx, model.Integration{
		Provider: model.IntegrationProviderGitLab,
		Secrets:  map[string]string{"token": "glpat-test-token"},
	})
	if err != nil || len(glRes.Resources) != 1 || glRes.Resources[0].Name != "acme/billing-worker" || !strings.Contains(glRes.CISnippet, "siembox_posture") {
		t.Fatalf("unexpected gitlab discovery: %+v err=%v", glRes, err)
	}

	// AWS SigV4
	awsRes, err := disc.Discover(ctx, model.Integration{
		Provider: model.IntegrationProviderAWS,
		Config:   map[string]any{"region": "eu-west-1"},
		Secrets:  map[string]string{"access_key": "AKIATEST", "secret_key": "SECRETKEYTEST", "session_token": "sts-session-01"},
	})
	if err != nil || len(awsRes.Resources) != 4 || !seenAWSSig || !seenAWSSessionTok {
		t.Fatalf("unexpected aws discovery: res=%+v err=%v sig=%v sts=%v", awsRes, err, seenAWSSig, seenAWSSessionTok)
	}

	// Cloudflare Zones + R2 + K2
	cfRes, err := disc.Discover(ctx, model.Integration{
		Provider:  model.IntegrationProviderCloudflare,
		Config:    map[string]any{"account_id": "cf-acct-99"},
		Secrets:   map[string]string{"api_token": "cf-bearer-tok", "r2_access_key": "r2ak", "r2_secret_key": "r2sk"},
		HasR2Keys: true,
	})
	if err != nil || len(cfRes.Resources) != 3 || cfRes.SuggestedR2 == nil || cfRes.SuggestedR2.Bucket != "siembox-cold-prod" || !cfRes.SuggestedR2.HasR2Keys {
		t.Fatalf("unexpected cloudflare discovery: %+v err=%v", cfRes, err)
	}
}
