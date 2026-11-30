package integrations

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

// ErrBlockedURL is returned when a custom integration base URL resolves to a forbidden
// private, loopback, link-local, or cloud metadata IP address.
var ErrBlockedURL = errors.New("integrations: target URL resolves to blocked private/loopback/link-local/metadata IP")

var blockedCIDRs = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"fe80::/10",
		"fc00::/7",
		"ff00::/8",
		"100::/64",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func isBlockedIP(ip netip.Addr) bool {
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
	for _, pfx := range blockedCIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateBaseURL enforces scheme, hostname, and SSRF IP/metadata restrictions on custom provider endpoints.
func ValidateBaseURL(rawURL string, allowPrivate bool) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("integrations: invalid base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("integrations: unsupported URL scheme %q (expected http or https)", u.Scheme)
	}
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return errors.New("integrations: URL missing hostname")
	}
	if !allowPrivate {
		if host == "localhost" ||
			strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".internal") ||
			host == "metadata.google.internal" ||
			host == "metadata" {
			return fmt.Errorf("%w: %s", ErrBlockedURL, host)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if isBlockedIP(ip) {
				return fmt.Errorf("%w: %s", ErrBlockedURL, host)
			}
		} else if isObfuscatedNumericIP(host) {
			return fmt.Errorf("%w: %s", ErrBlockedURL, host)
		}
	}
	return nil
}

// isObfuscatedNumericIP catches non-canonical IPv4 encodings accepted by OS resolvers
// (e.g., decimal 2130706433, hex 0x7f000001, octal 0177.0.0.1, or shorthand 127.1).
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

// Discoverer enumerates external repositories, cloud services, datastores, WAFs, R2 buckets,
// and Cloudflare K2 Streams over a DNS-pinning SSRF-safe (or test-injected) http.Client.
type Discoverer struct {
	client       *http.Client
	allowPrivate bool
}

// NewDiscoverer constructs a Discoverer with DNS-pinning SSRF protection and 10s timeout.
func NewDiscoverer(allowPrivate bool, timeout time.Duration) *Discoverer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	resolver := net.DefaultResolver

	dialCtx := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("integrations: invalid address %q: %w", addr, err)
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip.Unmap()}
		} else {
			resolved, err := resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("integrations: resolve %q: %w", host, err)
			}
			for _, ip := range resolved {
				addrs = append(addrs, ip.Unmap())
			}
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("integrations: host %q resolved to zero IPs", host)
		}
		if !allowPrivate {
			for _, ip := range addrs {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %s (%s)", ErrBlockedURL, host, ip.String())
				}
			}
		}
		var lastErr error
		for _, ip := range addrs {
			conn, err := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialCtx,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	return &Discoverer{
		allowPrivate: allowPrivate,
		client: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return errors.New("integrations: HTTP redirects are disallowed")
			},
		},
	}
}

// NewDiscovererWithClient constructs a Discoverer backed by a custom mockable *http.Client.
func NewDiscovererWithClient(client *http.Client, allowPrivate bool) *Discoverer {
	if client == nil {
		return NewDiscoverer(allowPrivate, 10*time.Second)
	}
	return &Discoverer{
		client:       client,
		allowPrivate: allowPrivate,
	}
}

// ValidateConfig checks any custom base URLs present in an integration's config map against SSRF rules.
func (d *Discoverer) ValidateConfig(cfg map[string]any) error {
	if cfg == nil {
		return nil
	}
	allowPrivate := d != nil && d.allowPrivate
	for _, k := range []string{"base_url", "ecs_endpoint", "rds_endpoint", "elasticache_endpoint", "wafv2_endpoint"} {
		if raw := configString(cfg, k); raw != "" {
			if err := ValidateBaseURL(raw, allowPrivate); err != nil {
				return err
			}
		}
	}
	return nil
}

// Discover enumerates external resources for integ using the configured provider credentials.
func (d *Discoverer) Discover(ctx context.Context, integ model.Integration) (*model.DiscoveryResult, error) {
	if d == nil || d.client == nil {
		d = NewDiscoverer(false, 10*time.Second)
	}
	if err := d.ValidateConfig(integ.Config); err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(integ.Provider)) {
	case model.IntegrationProviderGitHub:
		return d.discoverGitHub(ctx, integ)
	case model.IntegrationProviderGitLab:
		return d.discoverGitLab(ctx, integ)
	case model.IntegrationProviderAWS:
		return d.discoverAWS(ctx, integ)
	case model.IntegrationProviderCloudflare:
		return d.discoverCloudflare(ctx, integ)
	default:
		return nil, fmt.Errorf("integrations: unsupported provider %q", integ.Provider)
	}
}

// --- GitHub Discovery ---

func (d *Discoverer) discoverGitHub(ctx context.Context, integ model.Integration) (*model.DiscoveryResult, error) {
	token := firstSecret(integ.Secrets, "token", "api_token", "pat")
	if token == "" {
		return nil, errors.New("integrations: github token is required")
	}
	baseURL := strings.TrimRight(configString(integ.Config, "base_url"), "/")
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	if err := ValidateBaseURL(baseURL, d.allowPrivate); err != nil {
		return nil, err
	}

	org := strings.TrimSpace(configString(integ.Config, "org"))
	endpoint := baseURL + "/user/repos?per_page=100&sort=updated"
	if org != "" {
		endpoint = fmt.Sprintf("%s/orgs/%s/repos?per_page=100&sort=updated", baseURL, url.PathEscape(org))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "Siembox-Integrations/2.0")

	body, status, err := d.doRequest(req)
	if err != nil {
		return nil, fmt.Errorf("integrations: github request failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("integrations: github API returned HTTP %d: %s", status, truncateErr(body))
	}

	var repos []struct {
		ID            int64  `json:"id"`
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
		Language      string `json:"language"`
		HTMLURL       string `json:"html_url"`
		Private       bool   `json:"private"`
	}
	if err := json.Unmarshal(body, &repos); err != nil {
		return nil, fmt.Errorf("integrations: decode github repos: %w", err)
	}

	resources := make([]model.DiscoveredResource, 0, len(repos))
	for _, r := range repos {
		priv := "public"
		if r.Private {
			priv = "private"
		}
		resources = append(resources, model.DiscoveredResource{
			ID:            fmt.Sprintf("gh:%d", r.ID),
			Kind:          "repo",
			Name:          r.FullName,
			DefaultBranch: r.DefaultBranch,
			Language:      r.Language,
			URL:           r.HTMLURL,
			Meta:          map[string]string{"visibility": priv},
		})
	}
	return &model.DiscoveryResult{
		Provider:  model.IntegrationProviderGitHub,
		Resources: resources,
		CISnippet: githubActionsSnippet(),
		SyncedAt:  time.Now().UTC().UnixNano(),
	}, nil
}

// --- GitLab Discovery ---

func (d *Discoverer) discoverGitLab(ctx context.Context, integ model.Integration) (*model.DiscoveryResult, error) {
	token := firstSecret(integ.Secrets, "token", "api_token", "pat")
	if token == "" {
		return nil, errors.New("integrations: gitlab token is required")
	}
	baseURL := strings.TrimRight(configString(integ.Config, "base_url"), "/")
	if baseURL == "" {
		baseURL = "https://gitlab.com"
	}
	if err := ValidateBaseURL(baseURL, d.allowPrivate); err != nil {
		return nil, err
	}

	endpoint := baseURL + "/api/v4/projects?membership=true&per_page=100&order_by=last_activity_at"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("PRIVATE-TOKEN", token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Siembox-Integrations/2.0")

	body, status, err := d.doRequest(req)
	if err != nil {
		return nil, fmt.Errorf("integrations: gitlab request failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("integrations: gitlab API returned HTTP %d: %s", status, truncateErr(body))
	}

	var projects []struct {
		ID                int64  `json:"id"`
		PathWithNamespace string `json:"path_with_namespace"`
		DefaultBranch     string `json:"default_branch"`
		WebURL            string `json:"web_url"`
		Visibility        string `json:"visibility"`
	}
	if err := json.Unmarshal(body, &projects); err != nil {
		return nil, fmt.Errorf("integrations: decode gitlab projects: %w", err)
	}

	resources := make([]model.DiscoveredResource, 0, len(projects))
	for _, p := range projects {
		resources = append(resources, model.DiscoveredResource{
			ID:            fmt.Sprintf("gl:%d", p.ID),
			Kind:          "repo",
			Name:          p.PathWithNamespace,
			DefaultBranch: p.DefaultBranch,
			URL:           p.WebURL,
			Meta:          map[string]string{"visibility": p.Visibility},
		})
	}
	return &model.DiscoveryResult{
		Provider:  model.IntegrationProviderGitLab,
		Resources: resources,
		CISnippet: gitlabCISnippet(),
		SyncedAt:  time.Now().UTC().UnixNano(),
	}, nil
}

// --- AWS SigV4 Zero-SDK Discovery (ECS, RDS, ElastiCache, WAFv2) ---

func (d *Discoverer) discoverAWS(ctx context.Context, integ model.Integration) (*model.DiscoveryResult, error) {
	accessKey := firstSecret(integ.Secrets, "access_key", "access_key_id")
	secretKey := firstSecret(integ.Secrets, "secret_key", "secret_access_key")
	sessionToken := firstSecret(integ.Secrets, "session_token")
	if accessKey == "" || secretKey == "" {
		return nil, errors.New("integrations: aws access_key and secret_key are required")
	}
	region := configString(integ.Config, "region")
	if region == "" {
		region = "us-east-1"
	}

	var (
		resources []model.DiscoveredResource
		errs      []string
		succeeded int
	)

	// 1. ECS Clusters & Services
	if ecsRes, err := d.discoverAWSECS(ctx, integ.Config, region, accessKey, secretKey, sessionToken); err == nil {
		succeeded++
		resources = append(resources, ecsRes...)
	} else {
		errs = append(errs, "ecs: "+err.Error())
	}

	// 2. RDS DB Instances
	if rdsRes, err := d.discoverAWSRDS(ctx, integ.Config, region, accessKey, secretKey, sessionToken); err == nil {
		succeeded++
		resources = append(resources, rdsRes...)
	} else {
		errs = append(errs, "rds: "+err.Error())
	}

	// 3. ElastiCache Clusters
	if ecRes, err := d.discoverAWSElastiCache(ctx, integ.Config, region, accessKey, secretKey, sessionToken); err == nil {
		succeeded++
		resources = append(resources, ecRes...)
	} else {
		errs = append(errs, "elasticache: "+err.Error())
	}

	// 4. WAFv2 Regional WebACLs
	if wafRes, err := d.discoverAWSWAFv2(ctx, integ.Config, region, accessKey, secretKey, sessionToken); err == nil {
		succeeded++
		resources = append(resources, wafRes...)
	} else {
		errs = append(errs, "wafv2: "+err.Error())
	}

	if succeeded == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("integrations: aws discovery failed (%s)", strings.Join(errs, "; "))
	}

	return &model.DiscoveryResult{
		Provider:  model.IntegrationProviderAWS,
		Resources: resources,
		SyncedAt:  time.Now().UTC().UnixNano(),
	}, nil
}

func (d *Discoverer) discoverAWSECS(ctx context.Context, cfg map[string]any, region, ak, sk, st string) ([]model.DiscoveredResource, error) {
	ep := strings.TrimRight(configString(cfg, "ecs_endpoint"), "/")
	if ep == "" {
		ep = fmt.Sprintf("https://ecs.%s.amazonaws.com", region)
	}
	if err := ValidateBaseURL(ep, d.allowPrivate); err != nil {
		return nil, err
	}

	raw, status, err := d.doAWSJSON(ctx, ep+"/", "ecs", region, "AmazonEC2ContainerServiceV20141113.ListClusters", []byte(`{}`), ak, sk, st)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", status, truncateErr(raw))
	}
	var clustersResp struct {
		ClusterARNs []string `json:"clusterArns"`
	}
	if err := json.Unmarshal(raw, &clustersResp); err != nil {
		return nil, err
	}

	var out []model.DiscoveredResource
	for _, clusterARN := range clustersResp.ClusterARNs {
		payload, _ := json.Marshal(map[string]any{"cluster": clusterARN, "maxResults": 100})
		sRaw, sStatus, sErr := d.doAWSJSON(ctx, ep+"/", "ecs", region, "AmazonEC2ContainerServiceV20141113.ListServices", payload, ak, sk, st)
		if sErr != nil || sStatus < 200 || sStatus >= 300 {
			continue
		}
		var svcsResp struct {
			ServiceARNs []string `json:"serviceArns"`
		}
		if err := json.Unmarshal(sRaw, &svcsResp); err != nil {
			continue
		}
		for _, svcARN := range svcsResp.ServiceARNs {
			name := svcARN
			if idx := strings.LastIndexByte(svcARN, '/'); idx >= 0 && idx+1 < len(svcARN) {
				name = svcARN[idx+1:]
			}
			out = append(out, model.DiscoveredResource{
				ID:     svcARN,
				Kind:   "ecs_service",
				Name:   name,
				Region: region,
				ARN:    svcARN,
				Meta:   map[string]string{"cluster": clusterARN},
			})
		}
	}
	return out, nil
}

func (d *Discoverer) discoverAWSRDS(ctx context.Context, cfg map[string]any, region, ak, sk, st string) ([]model.DiscoveredResource, error) {
	ep := strings.TrimRight(configString(cfg, "rds_endpoint"), "/")
	if ep == "" {
		ep = fmt.Sprintf("https://rds.%s.amazonaws.com", region)
	}
	if err := ValidateBaseURL(ep, d.allowPrivate); err != nil {
		return nil, err
	}
	reqURL := ep + "/?Action=DescribeDBInstances&Version=2014-10-31"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	signAWSRequest(req, "rds", region, ak, sk, st, nil, time.Now().UTC())
	raw, status, err := d.doRequest(req)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", status, truncateErr(raw))
	}

	var parsed struct {
		Instances []struct {
			ID       string `xml:"DBInstanceIdentifier"`
			ARN      string `xml:"DBInstanceArn"`
			Engine   string `xml:"Engine"`
			Endpoint struct {
				Address string `xml:"Address"`
			} `xml:"Endpoint"`
		} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
	}
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]model.DiscoveredResource, 0, len(parsed.Instances))
	for _, db := range parsed.Instances {
		out = append(out, model.DiscoveredResource{
			ID:       firstNonEmpty(db.ARN, db.ID),
			Kind:     "rds_instance",
			Name:     db.ID,
			Region:   region,
			ARN:      db.ARN,
			Endpoint: db.Endpoint.Address,
			Meta:     map[string]string{"engine": db.Engine},
		})
	}
	return out, nil
}

func (d *Discoverer) discoverAWSElastiCache(ctx context.Context, cfg map[string]any, region, ak, sk, st string) ([]model.DiscoveredResource, error) {
	ep := strings.TrimRight(configString(cfg, "elasticache_endpoint"), "/")
	if ep == "" {
		ep = fmt.Sprintf("https://elasticache.%s.amazonaws.com", region)
	}
	if err := ValidateBaseURL(ep, d.allowPrivate); err != nil {
		return nil, err
	}
	reqURL := ep + "/?Action=DescribeCacheClusters&ShowCacheNodeInfo=true&Version=2015-02-02"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	signAWSRequest(req, "elasticache", region, ak, sk, st, nil, time.Now().UTC())
	raw, status, err := d.doRequest(req)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", status, truncateErr(raw))
	}

	var parsed struct {
		Clusters []struct {
			ID                    string `xml:"CacheClusterId"`
			ARN                   string `xml:"ARN"`
			Engine                string `xml:"Engine"`
			ConfigurationEndpoint struct {
				Address string `xml:"Address"`
			} `xml:"ConfigurationEndpoint"`
			CacheNodes []struct {
				Endpoint struct {
					Address string `xml:"Address"`
				} `xml:"Endpoint"`
			} `xml:"CacheNodes>CacheNode"`
		} `xml:"DescribeCacheClustersResult>CacheClusters>CacheCluster"`
	}
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]model.DiscoveredResource, 0, len(parsed.Clusters))
	for _, cl := range parsed.Clusters {
		addr := strings.TrimSpace(cl.ConfigurationEndpoint.Address)
		if addr == "" {
			for _, node := range cl.CacheNodes {
				if a := strings.TrimSpace(node.Endpoint.Address); a != "" {
					addr = a
					break
				}
			}
		}
		out = append(out, model.DiscoveredResource{
			ID:       firstNonEmpty(cl.ARN, cl.ID),
			Kind:     "elasticache",
			Name:     cl.ID,
			Region:   region,
			ARN:      cl.ARN,
			Endpoint: addr,
			Meta:     map[string]string{"engine": cl.Engine},
		})
	}
	return out, nil
}

func (d *Discoverer) discoverAWSWAFv2(ctx context.Context, cfg map[string]any, region, ak, sk, st string) ([]model.DiscoveredResource, error) {
	ep := strings.TrimRight(configString(cfg, "wafv2_endpoint"), "/")
	if ep == "" {
		ep = fmt.Sprintf("https://wafv2.%s.amazonaws.com", region)
	}
	if err := ValidateBaseURL(ep, d.allowPrivate); err != nil {
		return nil, err
	}
	raw, status, err := d.doAWSJSON(ctx, ep+"/", "wafv2", region, "AWSWAF_20190729.ListWebACLs", []byte(`{"Scope":"REGIONAL"}`), ak, sk, st)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", status, truncateErr(raw))
	}
	var parsed struct {
		WebACLs []struct {
			Name string `json:"Name"`
			ID   string `json:"Id"`
			ARN  string `json:"ARN"`
		} `json:"WebACLs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]model.DiscoveredResource, 0, len(parsed.WebACLs))
	for _, w := range parsed.WebACLs {
		out = append(out, model.DiscoveredResource{
			ID:     firstNonEmpty(w.ARN, w.ID),
			Kind:   "waf_webacl",
			Name:   w.Name,
			Region: region,
			ARN:    w.ARN,
		})
	}
	return out, nil
}

func (d *Discoverer) doAWSJSON(ctx context.Context, endpoint, service, region, amzTarget string, payload []byte, ak, sk, st string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", amzTarget)
	signAWSRequest(req, service, region, ak, sk, st, payload, time.Now().UTC())
	return d.doRequest(req)
}

func signAWSRequest(req *http.Request, service, region, accessKey, secretKey, sessionToken string, payload []byte, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
		req.Host = host
	}

	signedHeaderMap := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		signedHeaderMap["content-type"] = strings.TrimSpace(ct)
	}
	if t := req.Header.Get("X-Amz-Target"); t != "" {
		signedHeaderMap["x-amz-target"] = strings.TrimSpace(t)
	}
	if sessionToken != "" {
		signedHeaderMap["x-amz-security-token"] = sessionToken
	}

	keys := make([]string, 0, len(signedHeaderMap))
	for k := range signedHeaderMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(signedHeaderMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonURI := awsURIEncode(req.URL.Path, false)
	if canonURI == "" {
		canonURI = "/"
	}
	canonQuery := canonicalAWSQuery(req.URL.Query())
	canonicalReq := strings.Join([]string{
		req.Method,
		canonURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	reqSum := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(reqSum[:]),
	}, "\n")

	kDate := awsHMAC([]byte("AWS4"+secretKey), dateStamp)
	kRegion := awsHMAC(kDate, region)
	kService := awsHMAC(kRegion, service)
	kSigning := awsHMAC(kService, "aws4_request")
	sig := hex.EncodeToString(awsHMAC(kSigning, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig)
	req.Header.Set("Authorization", authHeader)
}

func awsHMAC(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func canonicalAWSQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsPercentEncode(k)+"="+awsPercentEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsPercentEncode(s string) string {
	return awsURIEncode(s, true)
}

// awsURIEncode performs strict RFC 3986 percent-encoding required by AWS Signature Version 4
// (keeping A-Z, a-z, 0-9, '-', '_', '.', and '~' unencoded).
func awsURIEncode(s string, encodeSlash bool) string {
	const hexChars = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' ||
			(!encodeSlash && c == '/') {
			sb.WriteByte(c)
			continue
		}
		sb.WriteByte('%')
		sb.WriteByte(hexChars[c>>4])
		sb.WriteByte(hexChars[c&0x0F])
	}
	return sb.String()
}

// --- Cloudflare Discovery (Zones, R2 Buckets, K2 Streams) ---

func (d *Discoverer) discoverCloudflare(ctx context.Context, integ model.Integration) (*model.DiscoveryResult, error) {
	token := firstSecret(integ.Secrets, "api_token", "token")
	if token == "" {
		return nil, errors.New("integrations: cloudflare api_token is required")
	}
	baseURL := strings.TrimRight(configString(integ.Config, "base_url"), "/")
	if baseURL == "" {
		baseURL = "https://api.cloudflare.com/client/v4"
	}
	if err := ValidateBaseURL(baseURL, d.allowPrivate); err != nil {
		return nil, err
	}
	accountID := strings.TrimSpace(configString(integ.Config, "account_id"))

	var (
		resources   []model.DiscoveredResource
		firstBucket string
		succeeded   int
		errs        []string
	)

	// 1. Zones
	if raw, status, err := d.doCFGet(ctx, baseURL+"/zones?per_page=50", token); err == nil && status >= 200 && status < 300 {
		succeeded++
		var parsed struct {
			Result []struct {
				ID     string `json:"id"`
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"result"`
		}
		if json.Unmarshal(raw, &parsed) == nil {
			for _, z := range parsed.Result {
				resources = append(resources, model.DiscoveredResource{
					ID:   "cf-zone:" + z.ID,
					Kind: "cf_zone",
					Name: z.Name,
					Meta: map[string]string{"status": z.Status, "zone_id": z.ID},
				})
			}
		}
	} else if err != nil {
		errs = append(errs, "zones: "+err.Error())
	} else {
		errs = append(errs, fmt.Sprintf("zones: HTTP %d", status))
	}

	if accountID != "" {
		// 2. R2 Buckets
		if raw, status, err := d.doCFGet(ctx, fmt.Sprintf("%s/accounts/%s/r2/buckets", baseURL, url.PathEscape(accountID)), token); err == nil && status >= 200 && status < 300 {
			succeeded++
			var parsed struct {
				Result struct {
					Buckets []struct {
						Name         string `json:"name"`
						Location     string `json:"location"`
						CreationDate string `json:"creation_date"`
					} `json:"buckets"`
				} `json:"result"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				for _, b := range parsed.Result.Buckets {
					if firstBucket == "" {
						firstBucket = b.Name
					}
					resources = append(resources, model.DiscoveredResource{
						ID:       "cf-r2:" + b.Name,
						Kind:     "cf_r2_bucket",
						Name:     b.Name,
						Region:   firstNonEmpty(b.Location, "auto"),
						Endpoint: fmt.Sprintf("https://%s.r2.cloudflarestorage.com", accountID),
					})
				}
			}
		} else if err != nil {
			errs = append(errs, "r2: "+err.Error())
		}

		// 3. Cloudflare K2 Streams
		if raw, status, err := d.doCFGet(ctx, fmt.Sprintf("%s/accounts/%s/k2/streams", baseURL, url.PathEscape(accountID)), token); err == nil && status >= 200 && status < 300 {
			succeeded++
			var parsed struct {
				Result []struct {
					ID       string `json:"id"`
					Name     string `json:"name"`
					Endpoint string `json:"endpoint"`
				} `json:"result"`
			}
			if json.Unmarshal(raw, &parsed) == nil {
				for _, st := range parsed.Result {
					streamID := firstNonEmpty(st.ID, st.Name)
					ep := st.Endpoint
					if ep == "" && streamID != "" {
						ep = fmt.Sprintf("https://%s.k2.cloudflarestorage.com", streamID)
					}
					resources = append(resources, model.DiscoveredResource{
						ID:       streamID,
						Kind:     "cf_k2_stream",
						Name:     firstNonEmpty(st.Name, streamID),
						Endpoint: ep,
					})
				}
			}
		} else if err != nil {
			errs = append(errs, "k2: "+err.Error())
		}
	}

	if succeeded == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("integrations: cloudflare discovery failed (%s)", strings.Join(errs, "; "))
	}

	var suggestedR2 *model.R2PreFill
	if accountID != "" {
		suggestedR2 = &model.R2PreFill{
			Endpoint:  fmt.Sprintf("https://%s.r2.cloudflarestorage.com", accountID),
			Region:    "auto",
			Bucket:    firstBucket,
			HasR2Keys: integ.HasR2Keys || (firstSecret(integ.Secrets, "r2_access_key") != "" && firstSecret(integ.Secrets, "r2_secret_key") != ""),
		}
	}

	return &model.DiscoveryResult{
		Provider:    model.IntegrationProviderCloudflare,
		Resources:   resources,
		SuggestedR2: suggestedR2,
		SyncedAt:    time.Now().UTC().UnixNano(),
	}, nil
}

func (d *Discoverer) doCFGet(ctx context.Context, endpoint, token string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Siembox-Integrations/2.0")
	return d.doRequest(req)
}

func (d *Discoverer) doRequest(req *http.Request) ([]byte, int, error) {
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

// SyntheticDemoDiscovery returns a zero-network, non-persisting discovery preview for --demo-workspace.
func SyntheticDemoDiscovery(provider string, integ *model.Integration) *model.DiscoveryResult {
	now := time.Now().UTC().UnixNano()
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case model.IntegrationProviderGitHub:
		return &model.DiscoveryResult{
			Provider:         model.IntegrationProviderGitHub,
			SyntheticPreview: true,
			CISnippet:        githubActionsSnippet(),
			SyncedAt:         now,
			Resources: []model.DiscoveredResource{
				{ID: "gh:1001", Kind: "repo", Name: "acme/commerce-mono", DefaultBranch: "main", Language: "TypeScript", URL: "https://github.com/acme/commerce-mono"},
				{ID: "gh:1002", Kind: "repo", Name: "acme/storefront-web", DefaultBranch: "main", Language: "TypeScript", URL: "https://github.com/acme/storefront-web"},
				{ID: "gh:1003", Kind: "repo", Name: "acme/commerce-sdk", DefaultBranch: "main", Language: "Go", URL: "https://github.com/acme/commerce-sdk"},
			},
		}
	case model.IntegrationProviderGitLab:
		return &model.DiscoveryResult{
			Provider:         model.IntegrationProviderGitLab,
			SyntheticPreview: true,
			CISnippet:        gitlabCISnippet(),
			SyncedAt:         now,
			Resources: []model.DiscoveredResource{
				{ID: "gl:2001", Kind: "repo", Name: "acme/commerce-mono", DefaultBranch: "main", URL: "https://gitlab.com/acme/commerce-mono"},
				{ID: "gl:2002", Kind: "repo", Name: "acme/billing-worker", DefaultBranch: "main", URL: "https://gitlab.com/acme/billing-worker"},
			},
		}
	case model.IntegrationProviderAWS:
		return &model.DiscoveryResult{
			Provider:         model.IntegrationProviderAWS,
			SyntheticPreview: true,
			SyncedAt:         now,
			Resources: []model.DiscoveredResource{
				{ID: "arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-checkout-api", Kind: "ecs_service", Name: "ecs-prod-checkout-api", Region: "eu-west-1", ARN: "arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-checkout-api"},
				{ID: "arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-storefront-web", Kind: "ecs_service", Name: "ecs-prod-storefront-web", Region: "eu-west-1", ARN: "arn:aws:ecs:eu-west-1:123456789012:service/acme-prod/ecs-prod-storefront-web"},
				{ID: "arn:aws:rds:eu-west-1:123456789012:db:orders-prod", Kind: "rds_instance", Name: "orders-prod", Region: "eu-west-1", ARN: "arn:aws:rds:eu-west-1:123456789012:db:orders-prod", Endpoint: "orders-prod.eu-west-1.rds.amazonaws.com"},
				{ID: "arn:aws:elasticache:eu-west-1:123456789012:cluster:session-cache", Kind: "elasticache", Name: "session-cache", Region: "eu-west-1", ARN: "arn:aws:elasticache:eu-west-1:123456789012:cluster:session-cache"},
				{ID: "arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/prod-api-waf/demo01", Kind: "waf_webacl", Name: "prod-api-waf", Region: "eu-west-1", ARN: "arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/prod-api-waf/demo01"},
			},
		}
	default:
		accountID := "cf-demo-account-01"
		if integ != nil {
			if a := configString(integ.Config, "account_id"); a != "" {
				accountID = a
			}
		}
		return &model.DiscoveryResult{
			Provider:         model.IntegrationProviderCloudflare,
			SyntheticPreview: true,
			SyncedAt:         now,
			SuggestedR2: &model.R2PreFill{
				Endpoint:  fmt.Sprintf("https://%s.r2.cloudflarestorage.com", accountID),
				Region:    "auto",
				Bucket:    "siembox-cold-demo",
				HasR2Keys: false,
			},
			Resources: []model.DiscoveredResource{
				{ID: "cf-zone:demo-01", Kind: "cf_zone", Name: "acme-shop.com", Meta: map[string]string{"status": "active"}},
				{ID: "cf-r2:siembox-cold-demo", Kind: "cf_r2_bucket", Name: "siembox-cold-demo", Region: "auto", Endpoint: fmt.Sprintf("https://%s.r2.cloudflarestorage.com", accountID)},
				{ID: "k2-commerce-edge-logs", Kind: "cf_k2_stream", Name: "k2-commerce-edge-logs", Endpoint: "https://k2-commerce-edge-logs.k2.cloudflarestorage.com"},
			},
		}
	}
}

func githubActionsSnippet() string {
	return `name: Siembox Security Posture
on: [push, pull_request]
jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Trivy + Semgrep + Gitleaks & upload to Siembox
        env:
          SIEMBOX_URL: ${{ secrets.SIEMBOX_URL }}
          SIEMBOX_API_KEY: ${{ secrets.SIEMBOX_INGEST_KEY }}
        run: |
          trivy fs --format json -o trivy.json .
          siembox scan upload trivy.json --format trivy --repo "$GITHUB_REPOSITORY" --branch "$GITHUB_REF_NAME" --attach-source`
}

func gitlabCISnippet() string {
	return `siembox_posture:
  stage: test
  script:
    - trivy fs --format json -o trivy.json .
    - siembox scan upload trivy.json --format trivy --repo "$CI_PROJECT_PATH" --branch "$CI_COMMIT_REF_NAME" --attach-source`
}

func configString(cfg map[string]any, key string) string {
	if cfg == nil {
		return ""
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func firstSecret(secrets map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(secrets[k]); v != "" {
			return v
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func truncateErr(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
