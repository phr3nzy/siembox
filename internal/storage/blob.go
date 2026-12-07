package storage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrBlobNotFound is returned when a requested object key does not exist in a BlobStore.
var ErrBlobNotFound = errors.New("storage: blob not found")

// BlobStore abstracts immutable segment and sidecar object storage across local disk and S3/R2.
type BlobStore interface {
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
	GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error)
	Stat(ctx context.Context, key string) (int64, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)
}

// ReaderAtOpener is an optional interface implemented by stores that support direct random-access
// or byte-range Parquet reads without downloading entire cold objects into RAM.
type ReaderAtOpener interface {
	OpenReaderAt(ctx context.Context, key string, knownSize int64) (io.ReaderAt, int64, func(), error)
}

type limitReadCloser struct {
	r io.Reader
	c io.Closer
}

func (l *limitReadCloser) Read(p []byte) (int, error) { return l.r.Read(p) }
func (l *limitReadCloser) Close() error               { return l.c.Close() }

// LocalFSStore implements BlobStore on a local directory using atomic temp-file writes and path-traversal guards.
type LocalFSStore struct {
	root string
}

// NewLocalFSStore initializes a directory-backed BlobStore rooted at root.
func NewLocalFSStore(root string) (*LocalFSStore, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("storage: root directory must not be empty")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("storage: abs root %s: %w", root, err)
	}
	if err := os.MkdirAll(absRoot, 0o750); err != nil {
		return nil, fmt.Errorf("storage: mkdir %s: %w", absRoot, err)
	}
	return &LocalFSStore{root: absRoot}, nil
}

func (s *LocalFSStore) resolveKey(key string) (string, error) {
	if err := validateObjectKey(key); err != nil {
		return "", err
	}
	target := filepath.Join(s.root, filepath.FromSlash(key))
	rel, err := filepath.Rel(s.root, target)
	if err != nil {
		return "", fmt.Errorf("storage: invalid key %q: %w", key, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("storage: path traversal rejected for key %q", key)
	}
	return target, nil
}

func validateObjectKey(key string) error {
	if key == "" {
		return errors.New("storage: object key must not be empty")
	}
	if strings.ContainsRune(key, '\x00') || strings.ContainsRune(key, '\\') || strings.HasPrefix(key, "/") {
		return fmt.Errorf("storage: invalid characters in object key %q", key)
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("storage: invalid path segment %q in key %q", seg, key)
		}
	}
	return nil
}

func (s *LocalFSStore) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dst, err := s.resolveKey(key)
	if err != nil {
		return err
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return fmt.Errorf("storage: mkdir %s: %w", parent, err)
	}

	tmp, err := os.CreateTemp(parent, ".tmp-blob-*")
	if err != nil {
		return fmt.Errorf("storage: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	written, err := io.Copy(tmp, r)
	if err != nil {
		cleanup()
		return fmt.Errorf("storage: write temp blob: %w", err)
	}
	if size >= 0 && written != size {
		cleanup()
		return fmt.Errorf("storage: size mismatch for %q: wrote %d, expected %d", key, written, size)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("storage: sync temp blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("storage: close temp blob: %w", err)
	}
	_ = os.Chmod(tmpName, 0o640)
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("storage: rename temp blob to %s: %w", dst, err)
	}
	if err := fsyncDir(parent); err != nil {
		return fmt.Errorf("storage: sync parent dir %s: %w", parent, err)
	}
	return nil
}

func fsyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (s *LocalFSStore) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	target, err := s.resolveKey(key)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, fmt.Errorf("%w: %w", ErrBlobNotFound, err)
		}
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if st.IsDir() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%w: %s is a directory", ErrBlobNotFound, key)
	}
	return f, st.Size(), nil
}

func (s *LocalFSStore) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if offset < 0 {
		return nil, errors.New("storage: negative range offset")
	}
	f, size, err := s.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	if length == 0 || offset >= size {
		_ = f.Close()
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	osFile := f.(*os.File)
	if _, err := osFile.Seek(offset, io.SeekStart); err != nil {
		_ = osFile.Close()
		return nil, err
	}
	if length < 0 || offset+length > size {
		length = size - offset
	}
	return &limitReadCloser{r: io.LimitReader(osFile, length), c: osFile}, nil
}

func (s *LocalFSStore) Stat(ctx context.Context, key string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	target, err := s.resolveKey(key)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, fmt.Errorf("%w: %w", ErrBlobNotFound, err)
		}
		return 0, err
	}
	if st.IsDir() {
		return 0, fmt.Errorf("%w: %s is a directory", ErrBlobNotFound, key)
	}
	return st.Size(), nil
}

// OpenReaderAt opens the underlying local file directly as an io.ReaderAt with zero buffering.
func (s *LocalFSStore) OpenReaderAt(ctx context.Context, key string, _ int64) (io.ReaderAt, int64, func(), error) {
	rc, size, err := s.Get(ctx, key)
	if err != nil {
		return nil, 0, nil, err
	}
	f := rc.(*os.File)
	return f, size, func() { _ = f.Close() }, nil
}

func (s *LocalFSStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	target, err := s.resolveKey(key)
	if err != nil {
		return err
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (s *LocalFSStore) List(ctx context.Context, prefix string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.ContainsRune(prefix, '\\') || strings.Contains(prefix, "..") || strings.HasPrefix(prefix, "/") {
		return nil, fmt.Errorf("storage: invalid list prefix %q", prefix)
	}

	var keys []string
	err := filepath.WalkDir(s.root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".tmp-blob-") {
			return nil
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return err
		}
		slashKey := filepath.ToSlash(rel)
		if strings.HasPrefix(slashKey, prefix) {
			keys = append(keys, slashKey)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(keys)
	return keys, nil
}

// S3Config configures a hardened S3Store for AWS S3, Cloudflare R2, or MinIO.
type S3Config struct {
	Endpoint       string
	Region         string
	Bucket         string
	Prefix         string // optional key prefix inside bucket
	AccessKey      string
	SecretKey      string
	SessionToken   string // optional AWS STS / ECS Task Role / IRSA session token
	UsePathStyle   *bool  // nil = auto (false for *.amazonaws.com, true for R2/MinIO/custom)
	HTTPClient     *http.Client
	MaxRetries     int           // defaults to 3 retries on 429/500/502/503/504 & net errors
	RetryBaseDelay time.Duration // defaults to 50ms
}

// S3Store implements BlobStore over S3, Cloudflare R2, and MinIO using stdlib HTTP and AWS Signature Version 4.
type S3Store struct {
	endpoint       *url.URL
	region         string
	bucket         string
	prefix         string
	accessKey      string
	secretKey      string
	sessionToken   string
	usePathStyle   bool
	maxRetries     int
	retryBaseDelay time.Duration
	client         *http.Client
}

func defaultS3HTTPClient() *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   64,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

func inferPathStyle(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndexByte(h, ':'); idx >= 0 {
		h = h[:idx]
	}
	// Standard AWS S3 endpoints default to virtual-hosted-style; R2, MinIO, and custom endpoints use path-style.
	if h == "s3.amazonaws.com" || (strings.HasPrefix(h, "s3.") && strings.HasSuffix(h, ".amazonaws.com")) {
		return false
	}
	return true
}

// NewS3Store constructs a zero-SDK-bloat S3/R2/MinIO client signed with AWS SigV4.
func NewS3Store(endpoint, region, bucket, accessKey, secretKey string) (*S3Store, error) {
	return NewS3StoreWithConfig(S3Config{
		Endpoint:  endpoint,
		Region:    region,
		Bucket:    bucket,
		AccessKey: accessKey,
		SecretKey: secretKey,
	})
}

// NewS3StoreWithClient constructs an S3/R2/MinIO client using a caller-supplied HTTP client.
func NewS3StoreWithClient(endpoint, region, bucket, accessKey, secretKey string, client *http.Client) (*S3Store, error) {
	return NewS3StoreWithConfig(S3Config{
		Endpoint:   endpoint,
		Region:     region,
		Bucket:     bucket,
		AccessKey:  accessKey,
		SecretKey:  secretKey,
		HTTPClient: client,
	})
}

// NewS3StoreWithConfig constructs a hardened S3/R2/MinIO BlobStore with connection pooling,
// virtual-hosted or path-style addressing, optional STS session tokens, and exponential retries.
func NewS3StoreWithConfig(cfg S3Config) (*S3Store, error) {
	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" {
		return nil, errors.New("storage: s3 endpoint must not be empty")
	}
	if !strings.Contains(rawEndpoint, "://") {
		rawEndpoint = "https://" + rawEndpoint
	}
	u, err := url.Parse(strings.TrimRight(rawEndpoint, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("storage: invalid s3 endpoint %q", cfg.Endpoint)
	}
	bucket := strings.TrimSpace(cfg.Bucket)
	if bucket == "" {
		return nil, errors.New("storage: s3 bucket must not be empty")
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "auto"
	}
	usePathStyle := inferPathStyle(u.Host)
	if cfg.UsePathStyle != nil {
		usePathStyle = *cfg.UsePathStyle
	}
	client := cfg.HTTPClient
	if client == nil {
		client = defaultS3HTTPClient()
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	baseDelay := cfg.RetryBaseDelay
	if baseDelay <= 0 {
		baseDelay = 50 * time.Millisecond
	}
	prefix := strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	return &S3Store{
		endpoint:       u,
		region:         region,
		bucket:         bucket,
		prefix:         prefix,
		accessKey:      cfg.AccessKey,
		secretKey:      cfg.SecretKey,
		sessionToken:   strings.TrimSpace(cfg.SessionToken),
		usePathStyle:   usePathStyle,
		maxRetries:     maxRetries,
		retryBaseDelay: baseDelay,
		client:         client,
	}, nil
}

func (s *S3Store) prefixedKey(key string) string {
	if s.prefix == "" {
		return key
	}
	if key == "" {
		return s.prefix
	}
	return s.prefix + "/" + key
}

func (s *S3Store) stripPrefix(fullKey string) string {
	if s.prefix == "" {
		return fullKey
	}
	return strings.TrimPrefix(fullKey, s.prefix+"/")
}

func isRetryableS3Status(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func (s *S3Store) sleepRetry(ctx context.Context, attempt int, retryAfter string) error {
	shift := attempt
	if shift < 0 {
		shift = 0
	} else if shift > 10 {
		shift = 10
	}
	delay := s.retryBaseDelay << shift
	if delay <= 0 || delay > 2*time.Second {
		delay = 2 * time.Second
	}
	// Add up to 25% jitter to prevent thundering herd retries.
	jitter := time.Duration(rand.Int64N(int64(delay/4 + 1)))
	delay += jitter
	if retryAfter != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs > 0 && secs <= 5 {
			delay = time.Duration(secs) * time.Second
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *S3Store) doWithRetry(ctx context.Context, buildReq func() (*http.Request, error)) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt <= s.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req, err := buildReq()
		if err != nil {
			return nil, err
		}
		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = err
			if attempt < s.maxRetries && ctx.Err() == nil {
				if sErr := s.sleepRetry(ctx, attempt, ""); sErr != nil {
					return nil, sErr
				}
				continue
			}
			return nil, lastErr
		}
		if isRetryableS3Status(resp.StatusCode) && attempt < s.maxRetries {
			ra := resp.Header.Get("Retry-After")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if sErr := s.sleepRetry(ctx, attempt, ra); sErr != nil {
				return nil, sErr
			}
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

// Put streams r to S3/R2 without double-buffering when r implements io.ReadSeeker + io.ReaderAt
// (e.g. *bytes.Reader or *os.File), using an independent SectionReader per retry attempt so
// early-error transport writeLoops never race with retry rewinds.
func (s *S3Store) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}

	var (
		ra          io.ReaderAt
		origPos     int64
		contentLen  int64
		payloadHash string
	)

	if seeker, okS := r.(io.ReadSeeker); okS {
		if readerAt, okRA := r.(io.ReaderAt); okRA {
			startPos, seekErr := seeker.Seek(0, io.SeekCurrent)
			if seekErr == nil {
				h := sha256.New()
				n, err := io.Copy(h, seeker)
				if err != nil {
					return err
				}
				if size >= 0 && n != size {
					return fmt.Errorf("storage: s3 put size mismatch: got %d, expected %d", n, size)
				}
				ra = readerAt
				origPos = startPos
				contentLen = n
				payloadHash = hex.EncodeToString(h.Sum(nil))
			}
		}
	}

	if ra == nil {
		var body []byte
		var err error
		if size >= 0 {
			body, err = io.ReadAll(io.LimitReader(r, size+1))
			if err != nil {
				return err
			}
			if int64(len(body)) != size {
				return fmt.Errorf("storage: s3 put size mismatch: got %d, expected %d", len(body), size)
			}
		} else {
			body, err = io.ReadAll(r)
			if err != nil {
				return err
			}
		}
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
		contentLen = int64(len(body))
		ra = bytes.NewReader(body)
		origPos = 0
	}

	fullKey := s.prefixedKey(key)

	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		var bodyReader io.Reader
		if contentLen > 0 {
			bodyReader = io.NopCloser(io.NewSectionReader(ra, origPos, contentLen))
		}
		req, err := s.newSignedRequestStream(ctx, http.MethodPut, fullKey, nil, bodyReader, contentLen, payloadHash, nil)
		if err != nil {
			return nil, err
		}
		req.ContentLength = contentLen
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("storage: s3 put %q status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (s *S3Store) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, 0, err
	}
	fullKey := s.prefixedKey(key)
	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		return s.newSignedRequest(ctx, http.MethodGet, fullKey, nil, nil, nil)
	})
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, 0, fmt.Errorf("%w: %s", ErrBlobNotFound, key)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, 0, fmt.Errorf("storage: s3 get %q status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return resp.Body, resp.ContentLength, nil
}

func (s *S3Store) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, err
	}
	if offset < 0 {
		return nil, errors.New("storage: negative range offset")
	}
	if length == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	rangeVal := fmt.Sprintf("bytes=%d-", offset)
	if length > 0 {
		rangeVal = fmt.Sprintf("bytes=%d-%d", offset, offset+length-1)
	}
	fullKey := s.prefixedKey(key)
	extra := map[string]string{"Range": rangeVal}

	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		return s.newSignedRequest(ctx, http.MethodGet, fullKey, nil, nil, extra)
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: %s", ErrBlobNotFound, key)
	}
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		_ = resp.Body.Close()
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if resp.StatusCode == http.StatusPartialContent {
		return resp.Body, nil
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Server ignored Range header and returned full object; skip offset bytes cleanly.
		if offset > 0 {
			if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil {
				_ = resp.Body.Close()
				if errors.Is(err, io.EOF) {
					return io.NopCloser(bytes.NewReader(nil)), nil
				}
				return nil, err
			}
		}
		if length > 0 {
			return &limitReadCloser{r: io.LimitReader(resp.Body, length), c: resp.Body}, nil
		}
		return resp.Body, nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return nil, fmt.Errorf("storage: s3 range get %q status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
}

func (s *S3Store) Stat(ctx context.Context, key string) (int64, error) {
	if err := validateObjectKey(key); err != nil {
		return 0, err
	}
	fullKey := s.prefixedKey(key)
	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		return s.newSignedRequest(ctx, http.MethodHead, fullKey, nil, nil, nil)
	})
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, fmt.Errorf("%w: %s", ErrBlobNotFound, key)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("storage: s3 head %q status %d", key, resp.StatusCode)
	}
	if resp.ContentLength >= 0 {
		return resp.ContentLength, nil
	}
	if cl := strings.TrimSpace(resp.Header.Get("Content-Length")); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil {
			return n, nil
		}
	}
	return 0, nil
}

// OpenReaderAt provides a range-backed io.ReaderAt with Parquet footer prefetch over S3/R2.
func (s *S3Store) OpenReaderAt(ctx context.Context, key string, knownSize int64) (io.ReaderAt, int64, func(), error) {
	size := knownSize
	if size <= 0 {
		var err error
		size, err = s.Stat(ctx, key)
		if err != nil {
			return nil, 0, nil, err
		}
	}
	ra := newDirectRangeReaderAt(ctx, s, key, size)
	return ra, size, func() {}, nil
}

func (s *S3Store) Delete(ctx context.Context, key string) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}
	fullKey := s.prefixedKey(key)
	resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
		return s.newSignedRequest(ctx, http.MethodDelete, fullKey, nil, nil, nil)
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("storage: s3 delete %q status %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
}

type listBucketResultXML struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key string `xml:"Key"`
	} `xml:"Contents"`
}

func (s *S3Store) List(ctx context.Context, prefix string) ([]string, error) {
	var keys []string
	var contToken string
	fullPrefix := s.prefixedKey(prefix)

	for {
		q := url.Values{}
		q.Set("list-type", "2")
		if fullPrefix != "" {
			q.Set("prefix", fullPrefix)
		}
		if contToken != "" {
			q.Set("continuation-token", contToken)
		}

		resp, err := s.doWithRetry(ctx, func() (*http.Request, error) {
			return s.newSignedRequest(ctx, http.MethodGet, "", q, nil, nil)
		})
		if err != nil {
			return nil, err
		}
		raw, rErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rErr != nil {
			return nil, rErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("storage: s3 list status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}

		var parsed listBucketResultXML
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("storage: parse s3 list xml: %w", err)
		}
		for _, item := range parsed.Contents {
			keys = append(keys, s.stripPrefix(item.Key))
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		contToken = parsed.NextContinuationToken
	}

	sort.Strings(keys)
	return keys, nil
}

const emptySHA256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func (s *S3Store) newSignedRequest(ctx context.Context, method, fullKey string, query url.Values, body []byte, extraHeaders map[string]string) (*http.Request, error) {
	payloadHash := emptySHA256Hex
	var bodyReader io.Reader
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
		bodyReader = bytes.NewReader(body)
	}
	return s.newSignedRequestStream(ctx, method, fullKey, query, bodyReader, int64(len(body)), payloadHash, extraHeaders)
}

func (s *S3Store) newSignedRequestStream(
	ctx context.Context,
	method, fullKey string,
	query url.Values,
	bodyReader io.Reader,
	contentLength int64,
	payloadHash string,
	extraHeaders map[string]string,
) (*http.Request, error) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	u := *s.endpoint
	var rawPath string
	if s.usePathStyle {
		rawPath = path.Join("/", s.endpoint.Path, s.bucket)
		if fullKey != "" {
			rawPath = rawPath + "/" + fullKey
		}
	} else {
		if !strings.HasPrefix(strings.ToLower(u.Host), strings.ToLower(s.bucket)+".") {
			u.Host = s.bucket + "." + u.Host
		}
		rawPath = path.Join("/", s.endpoint.Path)
		if fullKey != "" {
			if rawPath == "/" {
				rawPath = "/" + fullKey
			} else {
				rawPath = rawPath + "/" + fullKey
			}
		}
	}

	canonicalURI := awsURIEncode(rawPath, false)
	canonicalQuery := canonicalQueryString(query)

	u.Path = rawPath
	u.RawPath = canonicalURI
	u.RawQuery = canonicalQuery

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}
	if contentLength > 0 {
		req.ContentLength = contentLength
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	hostHdr := u.Host
	req.Host = hostHdr
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	var canonicalHeaders, signedHeaders string
	if s.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.sessionToken)
		canonicalHeaders = fmt.Sprintf(
			"host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\nx-amz-security-token:%s\n",
			strings.ToLower(hostHdr), payloadHash, amzDate, s.sessionToken,
		)
		signedHeaders = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
	} else {
		canonicalHeaders = fmt.Sprintf(
			"host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
			strings.ToLower(hostHdr), payloadHash, amzDate,
		)
		signedHeaders = "host;x-amz-content-sha256;x-amz-date"
	}

	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	canonHash := sha256.Sum256([]byte(canonicalReq))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(canonHash[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.accessKey, scope, signedHeaders, signature,
	)
	req.Header.Set("Authorization", authHeader)
	return req, nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for k, vals := range q {
		ek := awsURIEncode(k, true)
		for _, v := range vals {
			pairs = append(pairs, kv{k: ek, v: awsURIEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	var sb strings.Builder
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(p.k)
		sb.WriteByte('=')
		sb.WriteString(p.v)
	}
	return sb.String()
}

func awsURIEncode(input string, encodeSlash bool) string {
	const hexUpper = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(len(input))
	for i := 0; i < len(input); i++ {
		c := input[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (c == '/' && !encodeSlash) {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hexUpper[c>>4])
			sb.WriteByte(hexUpper[c&0x0F])
		}
	}
	return sb.String()
}
