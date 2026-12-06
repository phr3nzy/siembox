package ingest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
)

const (
	// K2OriginHeader identifies records mirrored outbound by Siembox's K2Producer so K2Consumer
	// skips self-produced records and prevents infinite echo loops.
	K2OriginHeader      = "X-Siembox-Origin"
	K2OriginMirrorValue = "k2-mirror"

	k2DefaultMaxRecords       = 500
	k2HardMaxRecords          = 1000
	k2DefaultPollMinBackoff   = 250 * time.Millisecond
	k2DefaultPollMaxBackoff   = 5 * time.Second
	k2DefaultQuotaBackoff     = 30 * time.Second
	k2DefaultLeaseExtendAfter = 2 * time.Minute
	k2ProducerQueueCap        = 4096
	k2ProducerFlushBatchSize  = 100
	k2ProducerFlushInterval   = 250 * time.Millisecond
	k2MaxRecordBytes          = 1 << 20   // 1 MiB per-record K2 limit
	k2MaxProduceWireBytes     = 4_500_000 // stay comfortably below 5 MB K2 request limit after base64 + JSON overhead
)

// K2Config configures a Cloudflare K2 Streams client, consumer, or producer.
type K2Config struct {
	StreamID         string
	Endpoint         string // defaults to https://<StreamID>.k2.cloudflarestorage.com
	Token            string
	TenantID         string
	SubscriptionName string
	StartAt          string // "earliest" or "latest" (default "latest")
	WorkerID         string
	MaxRecords       int
	MirrorSignals    []string // subset of "logs", "signals", "stories"
	HTTPClient       *http.Client
	AllowPrivate     bool // test-only: allow loopback http endpoints

	PollMinBackoff   time.Duration
	PollMaxBackoff   time.Duration
	QuotaBackoff     time.Duration
	LeaseExtendAfter time.Duration
}

func (c K2Config) normalized() (K2Config, error) {
	out := c
	out.StreamID = strings.TrimSpace(out.StreamID)
	out.Endpoint = strings.TrimRight(strings.TrimSpace(out.Endpoint), "/")
	out.Token = strings.TrimSpace(out.Token)
	out.TenantID = strings.TrimSpace(out.TenantID)
	out.SubscriptionName = strings.TrimSpace(out.SubscriptionName)
	out.StartAt = strings.ToLower(strings.TrimSpace(out.StartAt))
	out.WorkerID = strings.TrimSpace(out.WorkerID)

	if out.Endpoint == "" {
		if out.StreamID == "" {
			return out, errors.New("ingest: k2 stream_id or endpoint is required")
		}
		if sanitizeK2Name(out.StreamID) != out.StreamID {
			return out, errors.New("ingest: invalid k2 stream_id")
		}
		out.Endpoint = fmt.Sprintf("https://%s.k2.cloudflarestorage.com", out.StreamID)
	}
	parsedEndpoint, err := url.Parse(out.Endpoint)
	if err != nil || parsedEndpoint.Host == "" || parsedEndpoint.User != nil || parsedEndpoint.RawQuery != "" || parsedEndpoint.Fragment != "" || strings.Contains(parsedEndpoint.Path, "..") {
		return out, errors.New("ingest: invalid k2 endpoint URL")
	}
	hostLower := strings.ToLower(parsedEndpoint.Hostname())
	isLoopback := hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "::1"
	isCF := k2CloudflareHostRe.MatchString(hostLower)
	if isCF {
		if parsedEndpoint.Scheme != "https" {
			return out, errors.New("ingest: k2 cloudflare endpoint must use https")
		}
	} else if isLoopback && (out.AllowPrivate || out.HTTPClient != nil) {
		if parsedEndpoint.Scheme != "http" && parsedEndpoint.Scheme != "https" {
			return out, errors.New("ingest: invalid k2 loopback scheme")
		}
	} else {
		return out, errors.New("ingest: k2 endpoint host must be *.cloudflarestorage.com or *.cloudflare.com")
	}
	out.Endpoint = (&url.URL{
		Scheme: parsedEndpoint.Scheme,
		Host:   parsedEndpoint.Host,
		Path:   strings.TrimRight(parsedEndpoint.Path, "/"),
	}).String()
	if out.StartAt != "earliest" && out.StartAt != "latest" {
		out.StartAt = "latest"
	}
	if out.SubscriptionName == "" {
		tPart := sanitizeK2Name(out.TenantID)
		if tPart == "" {
			tPart = "default"
		}
		sPart := sanitizeK2Name(out.StreamID)
		if sPart == "" {
			sPart = "stream"
		}
		out.SubscriptionName = fmt.Sprintf("siembox-%s-%s", tPart, sPart)
		if len(out.SubscriptionName) > 128 {
			out.SubscriptionName = out.SubscriptionName[:128]
		}
	}
	if out.WorkerID == "" {
		out.WorkerID = "siembox-" + uuid.NewString()
	}
	if out.MaxRecords <= 0 {
		out.MaxRecords = k2DefaultMaxRecords
	}
	if out.MaxRecords > k2HardMaxRecords {
		out.MaxRecords = k2HardMaxRecords
	}
	if out.PollMinBackoff <= 0 {
		out.PollMinBackoff = k2DefaultPollMinBackoff
	}
	if out.PollMaxBackoff <= 0 {
		out.PollMaxBackoff = k2DefaultPollMaxBackoff
	}
	if out.PollMaxBackoff < out.PollMinBackoff {
		out.PollMaxBackoff = out.PollMinBackoff
	}
	if out.QuotaBackoff <= 0 {
		out.QuotaBackoff = k2DefaultQuotaBackoff
	}
	if out.LeaseExtendAfter <= 0 {
		out.LeaseExtendAfter = k2DefaultLeaseExtendAfter
	}
	return out, nil
}

func sanitizeK2Name(raw string) string {
	var sb strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('-')
		}
	}
	return strings.Trim(sb.String(), "-")
}

// K2APIError represents a structured error returned by Cloudflare K2 HTTP endpoints.
type K2APIError struct {
	StatusCode int
	Code       int
	Message    string
	Retry      bool
}

func (e *K2APIError) Error() string {
	return fmt.Sprintf("k2 http %d (code %d): %s", e.StatusCode, e.Code, e.Message)
}

// Retryable reports whether the K2 documentation specifies this error as safe to retry after backoff.
func (e *K2APIError) Retryable() bool {
	if e == nil {
		return false
	}
	if e.Retry {
		return true
	}
	switch e.Code {
	case 10211, 10214, 10216, 10217:
		return true
	default:
		return false
	}
}

// K2Record is a single record delivered by POST /subscriptions/{id}/consume.
type K2Record struct {
	TimestampMS int64             `json:"timestamp_ms"`
	Content     string            `json:"content"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// K2Batch is a leased batch returned by POST /subscriptions/{id}/consume.
type K2Batch struct {
	BatchID       string     `json:"batch_id"`
	LeasedUntilMS int64      `json:"leased_until_ms"`
	Records       []K2Record `json:"records"`
}

// K2ProduceRecord is an outbound record sent to POST /produce (standard base64 content).
type K2ProduceRecord struct {
	Content []byte
	Headers map[string]string
}

type k2WireProduceRecord struct {
	Content string            `json:"content"`
	Headers map[string]string `json:"headers,omitempty"`
}

type k2ProduceRequest struct {
	Records []k2WireProduceRecord `json:"records"`
}

type k2ProduceResponse struct {
	Success bool `json:"success"`
	Error   *struct {
		Code      int    `json:"code"`
		Message   string `json:"message"`
		Retryable bool   `json:"retryable"`
	} `json:"error,omitempty"`
}

type k2CFEnvelope[T any] struct {
	Result  T    `json:"result"`
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

var k2CloudflareHostRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*\.(k2\.cloudflarestorage\.com|cloudflare\.com)$`)

// K2Client implements the official Cloudflare K2 Streams HTTP produce & consume APIs.
type K2Client struct {
	baseURL      *url.URL
	token        string
	client       *http.Client
	allowPrivate bool
}

// NewK2Client constructs a pooled HTTP client targeting a Cloudflare K2 stream endpoint.
func NewK2Client(cfg K2Config) (*K2Client, error) {
	norm, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	baseURL, err := url.Parse(norm.Endpoint)
	if err != nil {
		return nil, err
	}
	httpClient := norm.HTTPClient
	if httpClient == nil {
		dialer := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		allowPrivate := norm.AllowPrivate
		httpClient = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if !allowPrivate {
						host, _, splitErr := net.SplitHostPort(addr)
						if splitErr != nil {
							return nil, splitErr
						}
						if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
							if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
								return nil, errors.New("ingest: k2 blocked private IP target")
							}
						}
					}
					return dialer.DialContext(ctx, network, addr)
				},
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	return &K2Client{
		baseURL:      baseURL,
		token:        norm.Token,
		client:       httpClient,
		allowPrivate: norm.AllowPrivate || norm.HTTPClient != nil,
	}, nil
}

func (c *K2Client) doJSON(ctx context.Context, method, reqPath string, reqBody any) ([]byte, int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	relPath := strings.TrimRight(c.baseURL.Path, "/") + reqPath
	targetURL := c.baseURL.ResolveReference(&url.URL{Path: relPath})
	targetHost := strings.ToLower(targetURL.Hostname())
	isCF := k2CloudflareHostRe.MatchString(targetHost)
	isLocal := c.allowPrivate && (targetHost == "127.0.0.1" || targetHost == "localhost" || targetHost == "::1")
	if !isCF && !isLocal {
		return nil, 0, errors.New("ingest: k2 target host not allowed")
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		return nil, 0, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return raw, resp.StatusCode, nil
}

func parseCFError(status int, raw []byte) error {
	var env k2CFEnvelope[json.RawMessage]
	if err := json.Unmarshal(raw, &env); err == nil && len(env.Errors) > 0 {
		e := env.Errors[0]
		return &K2APIError{
			StatusCode: status,
			Code:       e.Code,
			Message:    e.Message,
		}
	}
	return &K2APIError{
		StatusCode: status,
		Message:    strings.TrimSpace(string(raw)),
	}
}

// Probe verifies stream connectivity and token permissions via GET /subscriptions.
func (c *K2Client) Probe(ctx context.Context) error {
	raw, status, err := c.doJSON(ctx, http.MethodGet, "/subscriptions", nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return parseCFError(status, raw)
	}
	return nil
}

// EnsureSubscription idempotently creates (or resolves an existing) K2 subscription by name.
func (c *K2Client) EnsureSubscription(ctx context.Context, name, startAt string) (string, error) {
	if startAt != "earliest" && startAt != "latest" {
		startAt = "latest"
	}
	reqBody := map[string]any{
		"name":     name,
		"start_at": map[string]string{"type": startAt},
	}
	raw, status, err := c.doJSON(ctx, http.MethodPost, "/subscriptions", reqBody)
	if err != nil {
		return "", err
	}
	if status >= 200 && status < 300 {
		var env k2CFEnvelope[struct {
			ID string `json:"id"`
		}]
		if err := json.Unmarshal(raw, &env); err != nil {
			return "", fmt.Errorf("k2: parse create subscription response: %w", err)
		}
		if env.Success && env.Result.ID != "" {
			return env.Result.ID, nil
		}
	}

	apiErr := parseCFError(status, raw)
	var k2Err *K2APIError
	if errors.As(apiErr, &k2Err) && k2Err.Code == 10201 {
		// Subscription already exists with different start_at; look up existing ID by name.
		listRaw, listStatus, listErr := c.doJSON(ctx, http.MethodGet, "/subscriptions?name="+url.QueryEscape(name), nil)
		if listErr == nil && listStatus >= 200 && listStatus < 300 {
			var listEnv k2CFEnvelope[[]struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			}]
			if uErr := json.Unmarshal(listRaw, &listEnv); uErr == nil && listEnv.Success && len(listEnv.Result) > 0 && listEnv.Result[0].ID != "" {
				return listEnv.Result[0].ID, nil
			}
		}
	}
	return "", apiErr
}

// Consume leases up to maxRecords from subscription subID for workerID.
// When no new records are available, it returns a batch with BatchID == "" and len(Records) == 0.
func (c *K2Client) Consume(ctx context.Context, subID, workerID string, maxRecords int) (*K2Batch, error) {
	if maxRecords <= 0 {
		maxRecords = k2DefaultMaxRecords
	}
	if maxRecords > k2HardMaxRecords {
		maxRecords = k2HardMaxRecords
	}
	reqBody := map[string]any{
		"worker_id":   workerID,
		"max_records": maxRecords,
	}
	raw, status, err := c.doJSON(ctx, http.MethodPost, "/subscriptions/"+url.PathEscape(subID)+"/consume", reqBody)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, parseCFError(status, raw)
	}
	var env k2CFEnvelope[struct {
		BatchID       *string    `json:"batch_id"`
		LeasedUntilMS *int64     `json:"leased_until_ms"`
		Records       []K2Record `json:"records"`
	}]
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("k2: parse consume response: %w", err)
	}
	if !env.Success {
		return nil, parseCFError(status, raw)
	}
	out := &K2Batch{Records: env.Result.Records}
	if env.Result.BatchID != nil {
		out.BatchID = *env.Result.BatchID
	}
	if env.Result.LeasedUntilMS != nil {
		out.LeasedUntilMS = *env.Result.LeasedUntilMS
	}
	return out, nil
}

// Ack marks batchID as processed and advances the subscription cursor.
func (c *K2Client) Ack(ctx context.Context, subID, batchID, workerID string) error {
	path := fmt.Sprintf("/subscriptions/%s/batches/%s/ack", url.PathEscape(subID), url.PathEscape(batchID))
	raw, status, err := c.doJSON(ctx, http.MethodPost, path, map[string]string{"worker_id": workerID})
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return parseCFError(status, raw)
	}
	return nil
}

// Extend refreshes the lease on batchID for another 5 minutes, returning the new leased_until_ms.
func (c *K2Client) Extend(ctx context.Context, subID, batchID, workerID string) (int64, error) {
	path := fmt.Sprintf("/subscriptions/%s/batches/%s/extend", url.PathEscape(subID), url.PathEscape(batchID))
	raw, status, err := c.doJSON(ctx, http.MethodPost, path, map[string]string{"worker_id": workerID})
	if err != nil {
		return 0, err
	}
	if status < 200 || status >= 300 {
		return 0, parseCFError(status, raw)
	}
	var env k2CFEnvelope[struct {
		LeasedUntilMS int64 `json:"leased_until_ms"`
	}]
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, fmt.Errorf("k2: parse extend response: %w", err)
	}
	if !env.Success {
		return 0, parseCFError(status, raw)
	}
	return env.Result.LeasedUntilMS, nil
}

// Nack releases batchID immediately so K2 can redeliver it without waiting for lease expiry.
func (c *K2Client) Nack(ctx context.Context, subID, batchID, workerID string) error {
	path := fmt.Sprintf("/subscriptions/%s/batches/%s/nack", url.PathEscape(subID), url.PathEscape(batchID))
	raw, status, err := c.doJSON(ctx, http.MethodPost, path, map[string]string{"worker_id": workerID})
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return parseCFError(status, raw)
	}
	return nil
}

// Produce writes an atomic batch of standard-base64-encoded records to POST /produce.
// Retries up to 3 times ONLY when K2 explicitly reports error.retryable == true (e.g. code 10211).
func (c *K2Client) Produce(ctx context.Context, records []K2ProduceRecord) error {
	if len(records) == 0 {
		return nil
	}
	wire := k2ProduceRequest{
		Records: make([]k2WireProduceRecord, len(records)),
	}
	for i, r := range records {
		wire.Records[i] = k2WireProduceRecord{
			Content: base64.StdEncoding.EncodeToString(r.Content),
			Headers: r.Headers,
		}
	}

	delay := 100 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		raw, status, err := c.doJSON(ctx, http.MethodPost, "/produce", wire)
		if err != nil {
			return err
		}
		var resp k2ProduceResponse
		if uErr := json.Unmarshal(raw, &resp); uErr == nil {
			if status >= 200 && status < 300 && resp.Success {
				return nil
			}
			if resp.Error != nil {
				apiErr := &K2APIError{
					StatusCode: status,
					Code:       resp.Error.Code,
					Message:    resp.Error.Message,
					Retry:      resp.Error.Retryable,
				}
				if apiErr.Retry && attempt < 2 {
					if !sleepContext(ctx, delay) {
						return ctx.Err()
					}
					delay *= 2
					continue
				}
				return apiErr
			}
			if !resp.Success {
				return &K2APIError{StatusCode: status, Message: "produce returned success=false"}
			}
		}
		if status >= 200 && status < 300 {
			return nil
		}
		return &K2APIError{StatusCode: status, Message: strings.TrimSpace(string(raw))}
	}
	return errors.New("k2: produce retries exhausted")
}

// K2ConsumerStats exposes atomic operational telemetry for a running K2Consumer.
type K2ConsumerStats struct {
	ConsumedRecords  uint64
	SkippedEcho      uint64
	MalformedRecords uint64
	AckedBatches     uint64
	NackedBatches    uint64
	ExtendedLeases   uint64
	QuotaBackoffs    uint64
}

// K2Consumer continuously polls a Cloudflare K2 subscription, enforces per-tenant quotas,
// filters out self-mirrored records, extends long leases, and acks only after durable commit.
type K2Consumer struct {
	client  *K2Client
	cfg     K2Config
	sink    Sink
	tenants *tenant.Service
	meta    *meta.Store

	consumed  atomic.Uint64
	skipped   atomic.Uint64
	malformed atomic.Uint64
	acked     atomic.Uint64
	nacked    atomic.Uint64
	extended  atomic.Uint64
	quotaBO   atomic.Uint64
}

// NewK2Consumer constructs a tenant-isolated Cloudflare K2 Streams consumer.
func NewK2Consumer(cfg K2Config, sink Sink, tenants *tenant.Service, metaStore *meta.Store) (*K2Consumer, error) {
	norm, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	if norm.TenantID == "" {
		return nil, errors.New("ingest: k2 consumer tenant_id is required")
	}
	if sink == nil {
		return nil, errors.New("ingest: k2 consumer sink is required")
	}
	client, err := NewK2Client(norm)
	if err != nil {
		return nil, err
	}
	return &K2Consumer{
		client:  client,
		cfg:     norm,
		sink:    sink,
		tenants: tenants,
		meta:    metaStore,
	}, nil
}

// Stats returns a point-in-time snapshot of consumer counters.
func (c *K2Consumer) Stats() K2ConsumerStats {
	return K2ConsumerStats{
		ConsumedRecords:  c.consumed.Load(),
		SkippedEcho:      c.skipped.Load(),
		MalformedRecords: c.malformed.Load(),
		AckedBatches:     c.acked.Load(),
		NackedBatches:    c.nacked.Load(),
		ExtendedLeases:   c.extended.Load(),
		QuotaBackoffs:    c.quotaBO.Load(),
	}
}

// Run ensures the K2 subscription exists and polls until ctx is cancelled.
func (c *K2Consumer) Run(ctx context.Context) error {
	backoff := c.cfg.PollMinBackoff
	var subID string
	for subID == "" {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		id, err := c.client.EnsureSubscription(ctx, c.cfg.SubscriptionName, c.cfg.StartAt)
		if err == nil {
			subID = id
			break
		}
		if !sleepContext(ctx, backoff) {
			return ctx.Err()
		}
		backoff = min(backoff*2, c.cfg.PollMaxBackoff)
	}

	backoff = c.cfg.PollMinBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		batch, err := c.client.Consume(ctx, subID, c.cfg.WorkerID, c.cfg.MaxRecords)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var k2Err *K2APIError
			if errors.As(err, &k2Err) && k2Err.Code == 10215 {
				// Subscription was deleted or expired server-side; re-ensure it before continuing.
				if newID, subErr := c.client.EnsureSubscription(ctx, c.cfg.SubscriptionName, c.cfg.StartAt); subErr == nil && newID != "" {
					subID = newID
					backoff = c.cfg.PollMinBackoff
					continue
				}
			}
			if !sleepContext(ctx, backoff) {
				return ctx.Err()
			}
			backoff = min(backoff*2, c.cfg.PollMaxBackoff)
			continue
		}

		if batch.BatchID == "" || len(batch.Records) == 0 {
			if !sleepContext(ctx, backoff) {
				return ctx.Err()
			}
			backoff = min(backoff*2, c.cfg.PollMaxBackoff)
			continue
		}

		// Reset poll backoff when work arrives.
		backoff = c.cfg.PollMinBackoff
		c.processBatch(ctx, subID, batch)
	}
}

func (c *K2Consumer) processBatch(ctx context.Context, subID string, batch *K2Batch) {
	type decodedRec struct {
		ts      time.Time
		payload []byte
	}
	decoded := make([]decodedRec, 0, len(batch.Records))
	var batchBytes int64
	var skippedInBatch uint64

	for _, rec := range batch.Records {
		if isK2EchoRecord(rec.Headers) {
			skippedInBatch++
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(rec.Content)
		if err != nil {
			c.malformed.Add(1)
			continue
		}
		ts := time.Now().UTC()
		if rec.TimestampMS > 0 {
			ts = time.UnixMilli(rec.TimestampMS).UTC()
		}
		decoded = append(decoded, decodedRec{ts: ts, payload: raw})
		batchBytes += int64(len(raw))
	}
	if skippedInBatch > 0 {
		c.skipped.Add(skippedInBatch)
	}

	// If every record was filtered out (echo-loop or malformed), acknowledge to advance cursor.
	if len(decoded) == 0 {
		if err := c.client.Ack(ctx, subID, batch.BatchID, c.cfg.WorkerID); err == nil {
			c.acked.Add(1)
		}
		return
	}

	// Enforce per-tenant disk quota & rate limit before committing; on exhaustion, nack once and sleep.
	if c.tenants != nil && batchBytes > 0 {
		var diskBytes int64
		if c.meta != nil {
			if used, err := c.meta.TenantStorageBytes(ctx, c.cfg.TenantID); err == nil {
				diskBytes = used
			}
		}
		if err := c.tenants.AllowIngest(c.cfg.TenantID, batchBytes, diskBytes); err != nil {
			if errors.Is(err, tenant.ErrQuotaExceeded) || errors.Is(err, tenant.ErrRateLimited) {
				c.quotaBO.Add(1)
				if nErr := c.client.Nack(ctx, subID, batch.BatchID, c.cfg.WorkerID); nErr == nil {
					c.nacked.Add(1)
				}
				_ = sleepContext(ctx, c.cfg.QuotaBackoff)
				return
			}
			if nErr := c.client.Nack(ctx, subID, batch.BatchID, c.cfg.WorkerID); nErr == nil {
				c.nacked.Add(1)
			}
			_ = sleepContext(ctx, c.cfg.PollMinBackoff)
			return
		}
	}

	// Start background lease extender for long-running batches (>2m default).
	batchCtx, cancelBatch := context.WithCancel(ctx)
	var leaseLost atomic.Bool
	var extWG sync.WaitGroup
	extWG.Add(1)
	go func() {
		defer extWG.Done()
		ticker := time.NewTicker(c.cfg.LeaseExtendAfter)
		defer ticker.Stop()
		for {
			select {
			case <-batchCtx.Done():
				return
			case <-ticker.C:
				if _, err := c.client.Extend(batchCtx, subID, batch.BatchID, c.cfg.WorkerID); err != nil {
					var k2Err *K2APIError
					if errors.As(err, &k2Err) && k2Err.Code == 10218 {
						leaseLost.Store(true)
						cancelBatch()
						return
					}
				} else {
					c.extended.Add(1)
				}
			}
		}
	}()

	var (
		logs    []model.LogRecord
		spans   []model.SpanRecord
		metrics []model.MetricPoint
	)
	for _, dr := range decoded {
		if batchCtx.Err() != nil {
			break
		}
		l, sp, mt := routeK2Payload(c.cfg.TenantID, dr.payload, dr.ts)
		logs = append(logs, l...)
		spans = append(spans, sp...)
		metrics = append(metrics, mt...)
	}

	var ingestErr error
	if batchCtx.Err() != nil {
		ingestErr = batchCtx.Err()
	}
	if ingestErr == nil && len(logs) > 0 {
		ingestErr = c.sink.IngestLogs(batchCtx, c.cfg.TenantID, logs)
	}
	if ingestErr == nil && len(spans) > 0 {
		ingestErr = c.sink.IngestSpans(batchCtx, c.cfg.TenantID, spans)
	}
	if ingestErr == nil && len(metrics) > 0 {
		ingestErr = c.sink.IngestMetrics(batchCtx, c.cfg.TenantID, metrics)
	}

	cancelBatch()
	extWG.Wait()

	if leaseLost.Load() {
		// Lease expired/reassigned (10218); do not ack or nack, just request next batch.
		return
	}
	if ingestErr != nil {
		if ctx.Err() == nil {
			if nErr := c.client.Nack(ctx, subID, batch.BatchID, c.cfg.WorkerID); nErr == nil {
				c.nacked.Add(1)
			}
			_ = sleepContext(ctx, c.cfg.PollMinBackoff)
		}
		return
	}

	if err := c.client.Ack(ctx, subID, batch.BatchID, c.cfg.WorkerID); err == nil {
		c.acked.Add(1)
		c.consumed.Add(uint64(len(logs) + len(spans) + len(metrics)))
	}
}

func isK2EchoRecord(headers map[string]string) bool {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), K2OriginHeader) &&
			strings.EqualFold(strings.TrimSpace(v), K2OriginMirrorValue) {
			return true
		}
	}
	return false
}

func routeK2Payload(tenantID string, raw []byte, recTime time.Time) ([]model.LogRecord, []model.SpanRecord, []model.MetricPoint) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, nil
	}
	if trimmed[0] == '{' {
		if bytes.Contains(trimmed, []byte(`"resourceLogs"`)) {
			var req collogspb.ExportLogsServiceRequest
			if err := unmarshalOTLP(trimmed, true, &req); err == nil {
				if rows := ConvertOTLPLogs(tenantID, &req, recTime); len(rows) > 0 {
					return rows, nil, nil
				}
			}
		}
		if bytes.Contains(trimmed, []byte(`"resourceSpans"`)) {
			var req coltracepb.ExportTraceServiceRequest
			if err := unmarshalOTLP(trimmed, true, &req); err == nil {
				if rows := ConvertOTLPTraces(tenantID, &req, recTime); len(rows) > 0 {
					return nil, rows, nil
				}
			}
		}
		if bytes.Contains(trimmed, []byte(`"resourceMetrics"`)) {
			var req colmetricspb.ExportMetricsServiceRequest
			if err := unmarshalOTLP(trimmed, true, &req); err == nil {
				if rows := ConvertOTLPMetrics(tenantID, &req, recTime); len(rows) > 0 {
					return nil, nil, rows
				}
			}
		}
		if rec, err := ParseNDJSONLine(tenantID, trimmed, recTime); err == nil {
			return []model.LogRecord{rec}, nil, nil
		}
	}
	return []model.LogRecord{ParseSyslog(tenantID, string(trimmed), recTime)}, nil, nil
}

// K2Producer asynchronously mirrors selected telemetry/security events to a Cloudflare K2 stream
// over a bounded queue, stamping X-Siembox-Origin: k2-mirror so consumers skip echoed records.
type K2Producer struct {
	client    *K2Client
	mirrorSet map[string]bool
	ch        chan K2ProduceRecord
	dropped   atomic.Uint64
	sent      atomic.Uint64
}

// NewK2Producer creates an async bounded Cloudflare K2 mirror producer.
func NewK2Producer(cfg K2Config) (*K2Producer, error) {
	client, err := NewK2Client(cfg)
	if err != nil {
		return nil, err
	}
	mset := make(map[string]bool, 3)
	if len(cfg.MirrorSignals) == 0 {
		mset["signals"] = true
		mset["stories"] = true
	} else {
		for _, s := range cfg.MirrorSignals {
			clean := strings.ToLower(strings.TrimSpace(s))
			if clean != "" {
				mset[clean] = true
			}
		}
	}
	return &K2Producer{
		client:    client,
		mirrorSet: mset,
		ch:        make(chan K2ProduceRecord, k2ProducerQueueCap),
	}, nil
}

// Dropped returns the number of mirror records dropped because the bounded async queue was full.
func (p *K2Producer) Dropped() uint64 {
	if p == nil {
		return 0
	}
	return p.dropped.Load()
}

// Sent returns the number of mirror records successfully produced to K2.
func (p *K2Producer) Sent() uint64 {
	if p == nil {
		return 0
	}
	return p.sent.Load()
}

// Enqueue non-blockingly queues a mirrored record for kind ("logs" | "signals" | "stories").
func (p *K2Producer) Enqueue(tenantID, kind string, payload any) {
	if p == nil || !p.mirrorSet[kind] {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil || len(raw) == 0 || len(raw) > k2MaxRecordBytes {
		return
	}
	rec := K2ProduceRecord{
		Content: raw,
		Headers: map[string]string{
			K2OriginHeader:     K2OriginMirrorValue,
			"X-Siembox-Tenant": tenantID,
			"X-Siembox-Signal": kind,
		},
	}
	select {
	case p.ch <- rec:
	default:
		p.dropped.Add(1)
	}
}

func estimateK2WireRecordBytes(rec K2ProduceRecord) int {
	// Account for standard base64 4/3 expansion plus JSON field names/delimiters.
	b64Len := ((len(rec.Content) + 2) / 3) * 4
	hdrLen := 0
	for k, v := range rec.Headers {
		hdrLen += len(k) + len(v) + 6
	}
	return b64Len + hdrLen + 48
}

// Run drains the bounded mirror queue in batches until ctx is cancelled.
func (p *K2Producer) Run(ctx context.Context) {
	if p == nil {
		return
	}
	ticker := time.NewTicker(k2ProducerFlushInterval)
	defer ticker.Stop()

	var (
		batch      []K2ProduceRecord
		batchBytes int
	)
	flush := func(timeout time.Duration) {
		if len(batch) == 0 {
			return
		}
		fCtx, cancel := context.WithTimeout(context.Background(), timeout)
		if err := p.client.Produce(fCtx, batch); err == nil {
			p.sent.Add(uint64(len(batch)))
		} else {
			p.dropped.Add(uint64(len(batch)))
		}
		cancel()
		batch = batch[:0]
		batchBytes = 0
	}

	for {
		select {
		case <-ctx.Done():
			flush(2 * time.Second)
			return
		case rec := <-p.ch:
			recWireBytes := estimateK2WireRecordBytes(rec)
			if batchBytes+recWireBytes > k2MaxProduceWireBytes && len(batch) > 0 {
				flush(10 * time.Second)
			}
			batch = append(batch, rec)
			batchBytes += recWireBytes
			if len(batch) >= k2ProducerFlushBatchSize {
				flush(10 * time.Second)
			}
		case <-ticker.C:
			flush(10 * time.Second)
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
