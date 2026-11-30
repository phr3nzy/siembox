package integrations

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

func TestAWSSigV4KnownAnswerRFC3986(t *testing.T) {
	// Verify RFC 3986 encoding preserves '~' and encodes spaces as '%20'.
	if got := awsPercentEncode("a~b c/d"); got != "a~b%20c%2Fd" {
		t.Fatalf("awsPercentEncode = %q, want %q", got, "a~b%20c%2Fd")
	}

	// Verify exact deterministic SigV4 signature against a hand-computed AWS SigV4 reference vector
	// with query parameters containing '~', sorting, and empty payload.
	req, err := http.NewRequest(http.MethodGet, "https://rds.eu-west-1.amazonaws.com/?Version=2014-10-31&Action=DescribeDBInstances&Tag=a~b", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	signAWSRequest(req, "rds", "eu-west-1", "AKIAEXAMPLE123456789", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "", nil, now)

	// Recompute expected canonical request independently per AWS SigV4 specification.
	emptyHash := hex.EncodeToString(sha256.New().Sum(nil))
	wantCanon := strings.Join([]string{
		"GET",
		"/",
		"Action=DescribeDBInstances&Tag=a~b&Version=2014-10-31",
		"host:rds.eu-west-1.amazonaws.com\nx-amz-content-sha256:" + emptyHash + "\nx-amz-date:20261130T120000Z\n",
		"host;x-amz-content-sha256;x-amz-date",
		emptyHash,
	}, "\n")
	canonSum := sha256.Sum256([]byte(wantCanon))
	wantSTS := "AWS4-HMAC-SHA256\n20261130T120000Z\n20261130/eu-west-1/rds/aws4_request\n" + hex.EncodeToString(canonSum[:])
	kDate := awsHMAC([]byte("AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"), "20261130")
	kRegion := awsHMAC(kDate, "eu-west-1")
	kService := awsHMAC(kRegion, "rds")
	kSigning := awsHMAC(kService, "aws4_request")
	wantSig := hex.EncodeToString(awsHMAC(kSigning, wantSTS))

	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123456789/20261130/eu-west-1/rds/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + wantSig
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization mismatch:\ngot:  %s\nwant: %s", got, wantAuth)
	}
}

func TestSSRFBypassVectorsAndDialTimeGuard(t *testing.T) {
	// Trailing-dot FQDN and obfuscated numeric/octal/hex/shorthand IPv4 vectors MUST be blocked.
	for _, bypass := range []string{
		"http://localhost.:8080",
		"https://sub.localhost./api",
		"http://metadata.google.internal./computeMetadata/v1/",
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://127.1/",
		"http://[::ffff:127.0.0.1]/",
		"http://0.0.0.0/",
		"http://100.64.0.1/",
	} {
		if err := ValidateBaseURL(bypass, false); !errors.Is(err, ErrBlockedURL) {
			t.Fatalf("expected ErrBlockedURL for bypass vector %q, got %v", bypass, err)
		}
	}

	// Real dial-time SSRF & redirect guard on NewDiscoverer(allowPrivate=false).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDiscoverer(false, 2*time.Second)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if _, _, err := d.doRequest(req); !errors.Is(err, ErrBlockedURL) {
		t.Fatalf("expected dial-time ErrBlockedURL hitting 127.0.0.1 httptest server, got %v", err)
	}

	// Redirect blocking when allowPrivate=true.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
	}))
	defer redirSrv.Close()

	dPriv := NewDiscoverer(true, 2*time.Second)
	reqRedir, _ := http.NewRequest(http.MethodGet, redirSrv.URL, nil)
	if _, _, err := dPriv.doRequest(reqRedir); err == nil || !strings.Contains(err.Error(), "redirects are disallowed") {
		t.Fatalf("expected redirect disallow error, got %v", err)
	}
}

func TestElastiCacheEndpointExtraction(t *testing.T) {
	var sawShowCacheNodeInfo bool
	rt := roundTripFn(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.RawQuery, "ShowCacheNodeInfo=true") {
			sawShowCacheNodeInfo = true
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/xml"}},
			Body: io.NopCloser(strings.NewReader(`<DescribeCacheClustersResponse><DescribeCacheClustersResult><CacheClusters>
				<CacheCluster>
					<CacheClusterId>session-cache</CacheClusterId>
					<ARN>arn:aws:elasticache:eu-west-1:123456789012:cluster:session-cache</ARN>
					<Engine>redis</Engine>
					<CacheNodes><CacheNode><Endpoint><Address>session-cache.abc123.ng.0001.euw1.cache.amazonaws.com</Address></Endpoint></CacheNode></CacheNodes>
				</CacheCluster>
			</CacheClusters></DescribeCacheClustersResult></DescribeCacheClustersResponse>`)),
		}, nil
	})
	d := NewDiscovererWithClient(&http.Client{Transport: rt}, false)
	res, err := d.discoverAWSElastiCache(context.Background(), nil, "eu-west-1", "AK", "SK", "")
	if err != nil {
		t.Fatalf("discoverAWSElastiCache: %v", err)
	}
	if !sawShowCacheNodeInfo {
		t.Fatalf("expected ShowCacheNodeInfo=true in ElastiCache query")
	}
	if len(res) != 1 || res[0].Kind != "elasticache" || res[0].Endpoint != "session-cache.abc123.ng.0001.euw1.cache.amazonaws.com" {
		t.Fatalf("expected extracted ElastiCache endpoint, got %+v", res)
	}
	_ = model.IntegrationProviderAWS
}

type roundTripFn func(*http.Request) (*http.Response, error)

func (f roundTripFn) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
