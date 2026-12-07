package storage_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/storage"
	"github.com/phr3nzy/siembox/internal/store/meta"
)

type mockS3Server struct {
	mu               sync.Mutex
	objects          map[string][]byte
	fullGets         atomic.Int64
	rangeGets        atomic.Int64
	heads            atomic.Int64
	puts             atomic.Int64
	deletes          atomic.Int64
	transient503Left atomic.Int64
	lastAuth         string
	lastSessionToken string
	lastHost         string
	lastPath         string
}

func newMockS3Server() (*mockS3Server, *httptest.Server) {
	m := &mockS3Server{
		objects: make(map[string][]byte),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.lastAuth = r.Header.Get("Authorization")
		m.lastSessionToken = r.Header.Get("X-Amz-Security-Token")
		m.lastHost = r.Host
		m.lastPath = r.URL.Path
		m.mu.Unlock()

		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			http.Error(w, "missing sigv4 auth", http.StatusForbidden)
			return
		}
		if m.transient503Left.Add(-1) >= 0 {
			http.Error(w, "slow down", http.StatusServiceUnavailable)
			return
		}

		// Strip leading slash and bucket segment in path-style mode (or use path directly in virtual-hosted).
		key := strings.TrimPrefix(r.URL.Path, "/")

		switch r.Method {
		case http.MethodPut:
			m.puts.Add(1)
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			m.mu.Lock()
			m.objects[key] = raw
			m.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case http.MethodHead:
			m.heads.Add(1)
			m.mu.Lock()
			raw, ok := m.objects[key]
			m.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				pfx := r.URL.Query().Get("prefix")
				m.mu.Lock()
				var sb strings.Builder
				sb.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated>`)
				for k := range m.objects {
					// Strip bucket prefix for path-style keys.
					logical := k
					if slash := strings.IndexByte(k, '/'); slash >= 0 {
						logical = k[slash+1:]
					}
					if strings.HasPrefix(logical, pfx) {
						sb.WriteString(`<Contents><Key>`)
						sb.WriteString(logical)
						sb.WriteString(`</Key></Contents>`)
					}
				}
				sb.WriteString(`</ListBucketResult>`)
				m.mu.Unlock()
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(sb.String()))
				return
			}

			m.mu.Lock()
			raw, ok := m.objects[key]
			m.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}

			rangeHdr := r.Header.Get("Range")
			if strings.HasPrefix(rangeHdr, "bytes=") {
				m.rangeGets.Add(1)
				spec := strings.TrimPrefix(rangeHdr, "bytes=")
				parts := strings.SplitN(spec, "-", 2)
				start, err1 := strconv.ParseInt(parts[0], 10, 64)
				if err1 != nil || start < 0 || start >= int64(len(raw)) {
					w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
					return
				}
				end := int64(len(raw)) - 1
				if len(parts) == 2 && parts[1] != "" {
					if e, err2 := strconv.ParseInt(parts[1], 10, 64); err2 == nil && e < end {
						end = e
					}
				}
				slice := raw[start : end+1]
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(raw)))
				w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(slice)
				return
			}

			m.fullGets.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)

		case http.MethodDelete:
			m.deletes.Add(1)
			m.mu.Lock()
			delete(m.objects, key)
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		}
	}))
	return m, srv
}

func TestCachedBlobStoreRangeReadsAndLocalToS3Switchover(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	localStore, err := storage.NewLocalFSStore(filepath.Join(tmp, "segments"))
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	ms, err := meta.Open(filepath.Join(tmp, "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	defer func() { _ = ms.Close() }()

	cfg := config.Default()
	cfg.RetentionLogsDays = 30
	eng := storage.NewEngine(localStore, ms, cfg)

	// 1. Write pre-switchover segment #1 on local disk.
	now := time.Now().UTC()
	oldTS := now.Add(-40 * 24 * time.Hour).UnixNano()
	localRows := make([]model.LogRecord, 64)
	for i := range localRows {
		localRows[i] = model.LogRecord{
			TenantID:  "org-switch",
			Seq:       uint64(i + 1),
			Timestamp: oldTS + int64(i)*1000,
			IngestTS:  oldTS + int64(i)*1000,
			Severity:  "INFO",
			Service:   "checkout-api",
			Body:      fmt.Sprintf("legacy local segment log row %d alpha_local_token", i),
		}
	}
	segLocal, err := eng.WriteLogSegment(ctx, "org-switch", 0, localRows)
	if err != nil {
		t.Fatalf("WriteLogSegment local: %v", err)
	}
	if segLocal.StorageBackend != "local" {
		t.Fatalf("expected segLocal backend='local', got %q", segLocal.StorageBackend)
	}

	// 2. Start mock S3/R2 server with 1 injected transient 503 retry + STS SessionToken.
	mockS3, srv := newMockS3Server()
	defer srv.Close()
	mockS3.transient503Left.Store(1)

	usePath := true
	s3Store, err := storage.NewS3StoreWithConfig(storage.S3Config{
		Endpoint:       srv.URL,
		Region:         "auto",
		Bucket:         "siembox-cold",
		Prefix:         "prod-v2",
		AccessKey:      "AKIAEXAMPLE",
		SecretKey:      "SECRETEXAMPLE",
		SessionToken:   "STSTOKENEXAMPLE",
		UsePathStyle:   &usePath,
		RetryBaseDelay: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewS3StoreWithConfig: %v", err)
	}

	cacheDir := filepath.Join(tmp, "blob-cache")
	// 2 MiB cache so large segment fits and subsequent LRU test triggers eviction cleanly.
	cachedS3, err := storage.NewCachedBlobStore(s3Store, cacheDir, 2<<20)
	if err != nil {
		t.Fatalf("NewCachedBlobStore: %v", err)
	}

	// 3. Perform LIVE Local -> R2/S3 switchover.
	if err := eng.SwitchBackend("r2", cachedS3); err != nil {
		t.Fatalf("SwitchBackend r2: %v", err)
	}
	if got := eng.ActiveBackend(); got != "r2" {
		t.Fatalf("expected ActiveBackend='r2', got %q", got)
	}

	// 4. Write a >300 KiB compressed Parquet segment #2 on R2 to force 256 KiB aligned Range reads.
	recentTS := now.Add(-1 * time.Hour).UnixNano()
	s3Rows := make([]model.LogRecord, 6000)
	// Generate incompressible deterministic high-entropy tokens so Zstd compressed Parquet exceeds 256 KiB.
	var rngState uint64 = 0x9e3779b97f4a7c15
	nextHex := func() string {
		var b [24]byte
		for j := 0; j < 24; j += 8 {
			rngState ^= rngState << 13
			rngState ^= rngState >> 7
			rngState ^= rngState << 17
			x := rngState
			for k := 0; k < 8; k++ {
				b[j+k] = byte(x >> (k * 8))
			}
		}
		return fmt.Sprintf("%x", b)
	}
	for i := range s3Rows {
		s3Rows[i] = model.LogRecord{
			TenantID:  "org-switch",
			Seq:       uint64(1000 + i),
			Timestamp: recentTS + int64(i)*1000,
			IngestTS:  recentTS + int64(i)*1000,
			TraceID:   fmt.Sprintf("4bf92f3577b34da6%016x", i),
			SpanID:    fmt.Sprintf("%016x", i+1),
			Severity:  "WARN",
			Service:   "billing-worker",
			Host:      fmt.Sprintf("ecs-worker-%03d", i%40),
			Body:      fmt.Sprintf("r2 row=%d payload=%s %s beta_r2_token_%04d", i, nextHex(), nextHex(), i),
			Attrs: map[string]string{
				"order.id":  fmt.Sprintf("ord-%08d", i),
				"region":    "eu-west-1",
				"signature": nextHex(),
			},
		}
	}
	segR2, err := eng.WriteLogSegment(ctx, "org-switch", 0, s3Rows)
	if err != nil {
		t.Fatalf("WriteLogSegment r2: %v", err)
	}
	if segR2.StorageBackend != "r2" {
		t.Fatalf("expected segR2 backend='r2', got %q", segR2.StorageBackend)
	}

	// Verify STS SessionToken and SigV4 header reached S3 after 503 retry.
	mockS3.mu.Lock()
	gotToken := mockS3.lastSessionToken
	gotAuth := mockS3.lastAuth
	mockS3.mu.Unlock()
	if gotToken != "STSTOKENEXAMPLE" || !strings.Contains(gotAuth, "x-amz-security-token") {
		t.Fatalf("expected signed X-Amz-Security-Token, got token=%q auth=%q", gotToken, gotAuth)
	}

	// 5. Query BOTH pre-switchover local segment AND new R2 segment via SQLite segment list.
	allSegs, err := ms.ListSegments(ctx, "org-switch", model.SignalLogs, 0, now.UnixNano()+1000)
	if err != nil || len(allSegs) != 2 {
		t.Fatalf("expected 2 segments (local + r2), got %d (err=%v)", len(allSegs), err)
	}

	var gotLocalCount, gotR2Count int
	mockS3.fullGets.Store(0)
	mockS3.rangeGets.Store(0)

	for _, seg := range allSegs {
		_, _, err := eng.ScanLogs(ctx, seg, storage.ScanOptions{}, func(r model.LogRecord) bool {
			if seg.StorageBackend == "local" {
				gotLocalCount++
			} else {
				gotR2Count++
			}
			return true
		})
		if err != nil {
			t.Fatalf("ScanLogs(%s, backend=%s) failed: %v", seg.ID, seg.StorageBackend, err)
		}
	}
	if gotLocalCount != len(localRows) {
		t.Fatalf("legacy local segment read mismatch after switchover: got %d, want %d", gotLocalCount, len(localRows))
	}
	if gotR2Count != len(s3Rows) {
		t.Fatalf("r2 segment read mismatch: got %d, want %d", gotR2Count, len(s3Rows))
	}

	// Verify Range GETs were unconditionally used for the >256 KiB R2 Parquet file (zero full-object GETs).
	r2ParquetSize, err := s3Store.Stat(ctx, segR2.ObjectKey)
	if err != nil {
		t.Fatalf("s3Store.Stat(%s): %v", segR2.ObjectKey, err)
	}
	if r2ParquetSize <= 256<<10 {
		t.Fatalf("expected compressed R2 Parquet > 256 KiB to prove Range path, got %d bytes", r2ParquetSize)
	}
	if mockS3.rangeGets.Load() == 0 {
		t.Fatalf("expected Range GETs for >256KiB Parquet (%d B), got 0", r2ParquetSize)
	}
	if mockS3.fullGets.Load() != 0 {
		t.Fatalf("expected 0 full GETs for >256KiB Parquet, got %d", mockS3.fullGets.Load())
	}

	// 6. Second scan of the R2 segment must be served 100% from local disk LRU cache (0 new HTTP GETs/Range GETs).
	beforeRange := mockS3.rangeGets.Load()
	beforeFull := mockS3.fullGets.Load()
	var cachedCount int
	if _, _, err := eng.ScanLogs(ctx, *segR2, storage.ScanOptions{}, func(model.LogRecord) bool {
		cachedCount++
		return true
	}); err != nil {
		t.Fatalf("cached ScanLogs: %v", err)
	}
	if cachedCount != len(s3Rows) {
		t.Fatalf("cached scan row mismatch: got %d, want %d", cachedCount, len(s3Rows))
	}
	if mockS3.rangeGets.Load() != beforeRange || mockS3.fullGets.Load() != beforeFull {
		t.Fatalf("expected 0 HTTP requests on cached second scan, range delta=%d full delta=%d",
			mockS3.rangeGets.Load()-beforeRange, mockS3.fullGets.Load()-beforeFull)
	}

	// 7. Verify CachedBlobStore LRU eviction strictly bounds disk bytes <= maxBytes.
	smallCacheDir := filepath.Join(tmp, "small-lru")
	smallCache, err := storage.NewCachedBlobStore(s3Store, smallCacheDir, 1024)
	if err != nil {
		t.Fatalf("NewCachedBlobStore small: %v", err)
	}
	payload := bytes.Repeat([]byte("A"), 400)
	for i := 0; i < 6; i++ {
		k := fmt.Sprintf("lru/obj-%d.bin", i)
		if err := smallCache.Put(ctx, k, bytes.NewReader(payload), int64(len(payload))); err != nil {
			t.Fatalf("Put %s: %v", k, err)
		}
		rc, _, err := smallCache.Get(ctx, k)
		if err != nil {
			t.Fatalf("Get %s: %v", k, err)
		}
		_, _ = io.ReadAll(rc)
		_ = rc.Close()
	}
	st := smallCache.Stats()
	if st.UsedBytes > 1024 {
		t.Fatalf("LRU cache exceeded maxBytes: used=%d max=1024", st.UsedBytes)
	}
	if st.Entries > 2 {
		t.Fatalf("expected at most 2 entries of 400B in 1024B cache, got %d", st.Entries)
	}

	// 8. Retention deletes expired local segment from local disk without disturbing recent R2 segment.
	deleted, err := eng.EnforceRetention(ctx, "org-switch", now)
	if err != nil || deleted != 1 {
		t.Fatalf("EnforceRetention expected 1 expired local segment deleted, got %d (err=%v)", deleted, err)
	}
	if _, err := localStore.Stat(ctx, segLocal.ObjectKey); err == nil {
		t.Fatalf("expected expired local segment deleted from local disk")
	}
	if _, err := s3Store.Stat(ctx, segR2.ObjectKey); err != nil {
		t.Fatalf("expected recent R2 segment preserved on S3: %v", err)
	}
}

func TestS3StoreVirtualHostedAddressingAndRange(t *testing.T) {
	ctx := context.Background()
	mockS3, srv := newMockS3Server()
	defer srv.Close()

	// Route virtual-hosted Host header to local httptest server via custom Transport.
	virtualHostClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			cloned.URL.Scheme = "http"
			cloned.URL.Host = strings.TrimPrefix(srv.URL, "http://")
			// Preserve original Host header so mock observes virtual-hosted style!
			return http.DefaultTransport.RoundTrip(cloned)
		}),
	}
	pathStyleFalse := false
	s3, err := storage.NewS3StoreWithConfig(storage.S3Config{
		Endpoint:     "https://s3.eu-west-1.amazonaws.com",
		Region:       "eu-west-1",
		Bucket:       "acme-siembox",
		AccessKey:    "AKIAVHOST",
		SecretKey:    "SECRETVHOST",
		UsePathStyle: &pathStyleFalse,
		HTTPClient:   virtualHostClient,
	})
	if err != nil {
		t.Fatalf("NewS3StoreWithConfig virtual-hosted: %v", err)
	}

	data := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	if err := s3.Put(ctx, "segments/t1/test.bin", bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatalf("Put virtual-hosted: %v", err)
	}
	mockS3.mu.Lock()
	gotHost := mockS3.lastHost
	gotPath := mockS3.lastPath
	mockS3.mu.Unlock()
	if gotHost != "acme-siembox.s3.eu-west-1.amazonaws.com" {
		t.Fatalf("expected virtual-hosted Host header, got %q", gotHost)
	}
	if gotPath != "/segments/t1/test.bin" {
		t.Fatalf("expected virtual-hosted path without bucket prefix, got %q", gotPath)
	}

	rc, err := s3.GetRange(ctx, "segments/t1/test.bin", 10, 6)
	if err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	gotSlice, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotSlice) != "abcdef" {
		t.Fatalf("GetRange got %q, want %q", string(gotSlice), "abcdef")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type blockingRangeStore struct {
	data        []byte
	startedCh   chan struct{}
	releaseCh   chan struct{}
	startOnce   sync.Once
	cancelCount atomic.Int32
}

func (b *blockingRangeStore) Put(context.Context, string, io.Reader, int64) error { return nil }
func (b *blockingRangeStore) Get(ctx context.Context, _ string) (io.ReadCloser, int64, error) {
	b.startOnce.Do(func() { close(b.startedCh) })
	select {
	case <-ctx.Done():
		b.cancelCount.Add(1)
		return nil, 0, ctx.Err()
	case <-b.releaseCh:
		return io.NopCloser(bytes.NewReader(b.data)), int64(len(b.data)), nil
	}
}
func (b *blockingRangeStore) GetRange(ctx context.Context, _ string, offset, length int64) (io.ReadCloser, error) {
	b.startOnce.Do(func() { close(b.startedCh) })
	select {
	case <-ctx.Done():
		b.cancelCount.Add(1)
		return nil, ctx.Err()
	case <-b.releaseCh:
		end := min(offset+length, int64(len(b.data)))
		return io.NopCloser(bytes.NewReader(b.data[offset:end])), nil
	}
}
func (b *blockingRangeStore) Stat(context.Context, string) (int64, error) {
	return int64(len(b.data)), nil
}
func (b *blockingRangeStore) Delete(context.Context, string) error { return nil }
func (b *blockingRangeStore) List(context.Context, string) ([]string, error) {
	return nil, nil
}

func TestCachedBlobStoreSingleflightCancelDoesNotPoisonPeer(t *testing.T) {
	payload := bytes.Repeat([]byte("Z"), 600<<10) // > 256 KiB so OpenReaderAt uses block singleflight
	inner := &blockingRangeStore{
		data:      payload,
		startedCh: make(chan struct{}),
		releaseCh: make(chan struct{}),
	}
	cached, err := storage.NewCachedBlobStore(inner, t.TempDir(), 4<<20)
	if err != nil {
		t.Fatalf("NewCachedBlobStore: %v", err)
	}

	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB := context.Background()

	raA, _, closeA, err := cached.OpenReaderAt(ctxA, "segments/shared.parquet", int64(len(payload)))
	if err != nil {
		t.Fatalf("OpenReaderAt A: %v", err)
	}
	defer closeA()
	raB, _, closeB, err := cached.OpenReaderAt(ctxB, "segments/shared.parquet", int64(len(payload)))
	if err != nil {
		t.Fatalf("OpenReaderAt B: %v", err)
	}
	defer closeB()

	errA := make(chan error, 1)
	errB := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, e := raA.ReadAt(buf, 0)
		errA <- e
	}()
	<-inner.startedCh
	go func() {
		buf := make([]byte, 16)
		_, e := raB.ReadAt(buf, 0)
		errB <- e
	}()
	time.Sleep(20 * time.Millisecond)
	cancelA()
	close(inner.releaseCh)

	if eB := <-errB; eB != nil {
		t.Fatalf("peer B poisoned by caller A context cancellation: %v", eB)
	}
	_ = <-errA
}

func TestCachedBlobStoreGetSingleflightAndStatCacheBound(t *testing.T) {
	mockS3, srv := newMockS3Server()
	defer srv.Close()

	usePath := true
	s3Store, err := storage.NewS3StoreWithConfig(storage.S3Config{
		Endpoint:     srv.URL,
		Region:       "auto",
		Bucket:       "siembox-sf",
		AccessKey:    "AKIA",
		SecretKey:    "SECRET",
		UsePathStyle: &usePath,
	})
	if err != nil {
		t.Fatalf("NewS3StoreWithConfig: %v", err)
	}
	cached, err := storage.NewCachedBlobStore(s3Store, t.TempDir(), 4<<20)
	if err != nil {
		t.Fatalf("NewCachedBlobStore: %v", err)
	}

	ctx := context.Background()
	payload := []byte("singleflight-index-blob-payload")
	if err := s3Store.Put(ctx, "segments/t1/idx.sbidx", bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("s3Store.Put: %v", err)
	}
	mockS3.fullGets.Store(0)

	const workers = 12
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			rc, sz, err := cached.Get(ctx, "segments/t1/idx.sbidx")
			if err != nil {
				errs <- err
				return
			}
			got, rErr := io.ReadAll(rc)
			_ = rc.Close()
			if rErr != nil || sz != int64(len(payload)) || !bytes.Equal(got, payload) {
				errs <- fmt.Errorf("unexpected Get result: sz=%d err=%v", sz, rErr)
				return
			}
			errs <- nil
		}()
	}
	close(startCh)
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	if gets := mockS3.fullGets.Load(); gets != 1 {
		t.Fatalf("expected singleflight Get to issue 1 upstream GET, got %d", gets)
	}
}
