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
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ErrBlobNotFound is returned when a requested object key does not exist in a BlobStore.
var ErrBlobNotFound = errors.New("storage: blob not found")

// BlobStore abstracts immutable segment and sidecar object storage across local disk and S3/R2.
type BlobStore interface {
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, int64, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)
}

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
	return nil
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

// S3Store implements BlobStore over S3, Cloudflare R2, and MinIO using stdlib HTTP and AWS Signature Version 4.
type S3Store struct {
	endpoint  *url.URL
	region    string
	bucket    string
	accessKey string
	secretKey string
	client    *http.Client
}

// NewS3Store constructs a zero-SDK-bloat S3/R2/MinIO client signed with AWS SigV4.
func NewS3Store(endpoint, region, bucket, accessKey, secretKey string) (*S3Store, error) {
	rawEndpoint := strings.TrimSpace(endpoint)
	if rawEndpoint == "" {
		return nil, errors.New("storage: s3 endpoint must not be empty")
	}
	if !strings.Contains(rawEndpoint, "://") {
		rawEndpoint = "https://" + rawEndpoint
	}
	u, err := url.Parse(strings.TrimRight(rawEndpoint, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("storage: invalid s3 endpoint %q", endpoint)
	}
	if strings.TrimSpace(bucket) == "" {
		return nil, errors.New("storage: s3 bucket must not be empty")
	}
	if strings.TrimSpace(region) == "" {
		region = "auto"
	}
	return &S3Store{
		endpoint:  u,
		region:    region,
		bucket:    bucket,
		accessKey: accessKey,
		secretKey: secretKey,
		client:    &http.Client{Timeout: 60 * time.Second},
	}, nil
}

func (s *S3Store) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}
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

	req, err := s.newSignedRequest(ctx, http.MethodPut, key, nil, body)
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(body))

	resp, err := s.client.Do(req)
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
	req, err := s.newSignedRequest(ctx, http.MethodGet, key, nil, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := s.client.Do(req)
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

func (s *S3Store) Delete(ctx context.Context, key string) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}
	req, err := s.newSignedRequest(ctx, http.MethodDelete, key, nil, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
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

	for {
		q := url.Values{}
		q.Set("list-type", "2")
		if prefix != "" {
			q.Set("prefix", prefix)
		}
		if contToken != "" {
			q.Set("continuation-token", contToken)
		}

		req, err := s.newSignedRequest(ctx, http.MethodGet, "", q, nil)
		if err != nil {
			return nil, err
		}
		resp, err := s.client.Do(req)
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
			keys = append(keys, item.Key)
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		contToken = parsed.NextContinuationToken
	}

	sort.Strings(keys)
	return keys, nil
}

func (s *S3Store) newSignedRequest(ctx context.Context, method, key string, query url.Values, body []byte) (*http.Request, error) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	rawPath := path.Join("/", s.endpoint.Path, s.bucket)
	if key != "" {
		rawPath = rawPath + "/" + key
	}

	canonicalURI := awsURIEncode(rawPath, false)
	canonicalQuery := canonicalQueryString(query)

	u := *s.endpoint
	u.Path = rawPath
	u.RawPath = canonicalURI
	u.RawQuery = canonicalQuery

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])

	hostHdr := u.Host
	req.Host = hostHdr
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		strings.ToLower(hostHdr), payloadHash, amzDate)
	const signedHeaders = "host;x-amz-content-sha256;x-amz-date"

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
