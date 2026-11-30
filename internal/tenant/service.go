package tenant

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"golang.org/x/crypto/argon2"
)

// Re-exported canonical model types and key scopes.
type (
	KeyScope = model.KeyScope
	Tenant   = model.Tenant
	User     = model.User
	Session  = model.Session
	APIKey   = model.APIKey
)

const (
	ScopeIngest       KeyScope = model.ScopeIngest
	ScopeQuery        KeyScope = model.ScopeQuery
	ScopeAdmin        KeyScope = model.ScopeAdmin
	ScopeReadOnlyDemo KeyScope = model.ScopeReadOnlyDemo

	// DemoPublicAPIKey is the deterministic read-only showcase API key provisioned when --demo-workspace is enabled.
	DemoPublicAPIKey = "sbx_dem_000000000000000000000000000000000000000000000000"

	argonTime    uint32 = 2
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	sessionTTL          = 7 * 24 * time.Hour
)

var (
	ErrUnauthorized  = errors.New("tenant: unauthorized")
	ErrForbidden     = errors.New("tenant: forbidden")
	ErrQuotaExceeded = errors.New("tenant: disk storage quota exceeded")
	ErrRateLimited   = errors.New("tenant: ingest rate limit exceeded")

	dummySHA256 = make([]byte, sha256.Size)
)

// Principal describes the authenticated caller identity and authorization scope.
type Principal struct {
	TenantID string   `json:"tenant_id"`
	Scope    KeyScope `json:"scope"`
	KeyID    string   `json:"key_id,omitempty"`
	UserID   string   `json:"user_id,omitempty"`
	Email    string   `json:"email,omitempty"`
	Role     string   `json:"role,omitempty"`
	IsDemo   bool     `json:"is_demo,omitempty"`
}

// CanIngest reports whether the principal may append telemetry batches.
func (p *Principal) CanIngest() bool {
	if p == nil || p.IsDemo || p.Scope == ScopeReadOnlyDemo {
		return false
	}
	return p.Scope == ScopeIngest || p.Scope == ScopeAdmin
}

// CanQuery reports whether the principal may run SiQL queries, inspect traces, or view SIEM views.
func (p *Principal) CanQuery() bool {
	if p == nil {
		return false
	}
	return p.Scope == ScopeQuery || p.Scope == ScopeAdmin || p.Scope == ScopeReadOnlyDemo
}

// CanMutate reports whether the principal may modify rules, cases, keys, or tenant settings.
func (p *Principal) CanMutate() bool {
	if p == nil || p.IsDemo || p.Scope == ScopeReadOnlyDemo {
		return false
	}
	return p.Scope == ScopeAdmin
}

// BootstrapResult summarizes the outcome of idempotent --single-org provisioning.
type BootstrapResult struct {
	Tenant       Tenant `json:"tenant"`
	AdminAPIKey  string `json:"admin_api_key,omitempty"`
	IngestAPIKey string `json:"ingest_api_key,omitempty"`
	Created      bool   `json:"created"`
}

const (
	apiKeyCacheTTL      = 5 * time.Second
	apiKeyCacheMaxSize  = 4096
	sessionCacheTTL     = 10 * time.Second
	sessionCacheMaxSize = 4096
)

type cachedAPIKey struct {
	principal   Principal
	epoch       uint64
	expiresAtNS int64
}

type cachedSession struct {
	principal      Principal
	epoch          uint64
	sessionExpAtNS int64
	cacheExpiresNS int64
}

// Service manages multi-tenant workspaces, Argon2id operator accounts, scoped API keys,
// per-tenant token-bucket rate limits, and storage byte quotas.
type Service struct {
	store       *meta.Store
	cfg         *config.Config
	limiter     *RateLimiter
	keyCacheMu  sync.RWMutex
	keyCache    map[[sha256.Size]byte]cachedAPIKey
	sessCacheMu sync.RWMutex
	sessCache   map[[sha256.Size]byte]cachedSession
}

// NewService constructs a multi-tenant authentication and quota service.
func NewService(store *meta.Store, cfg *config.Config) *Service {
	if cfg == nil {
		cfg = config.Default()
	}
	return &Service{
		store:     store,
		cfg:       cfg,
		limiter:   NewRateLimiter(cfg.TenantIngestBytesPerSec, cfg.TenantIngestBurstBytes),
		keyCache:  make(map[[sha256.Size]byte]cachedAPIKey),
		sessCache: make(map[[sha256.Size]byte]cachedSession),
	}
}

// CreateTenant provisions a new isolated tenant workspace.
func (s *Service) CreateTenant(ctx context.Context, slug, name string) (*Tenant, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	name = strings.TrimSpace(name)
	if slug == "" || name == "" {
		return nil, errors.New("tenant: slug and name are required")
	}
	t := Tenant{
		ID:         uuid.NewString(),
		Slug:       slug,
		Name:       name,
		QuotaBytes: s.cfg.TenantDiskQuotaBytes,
		IsDemo:     false,
		CreatedAt:  time.Now().UnixNano(),
	}
	if err := s.store.CreateTenant(ctx, t); err != nil {
		return nil, err
	}
	return &t, nil
}

// CreateUser registers an operator account with an Argon2id password hash.
func (s *Service) CreateUser(ctx context.Context, tenantID, email, password, role string) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if tenantID == "" || email == "" || password == "" {
		return nil, errors.New("tenant: tenantID, email, and password are required")
	}
	if strings.TrimSpace(role) == "" {
		role = "admin"
	}

	hash, err := hashPasswordArgon2id(password)
	if err != nil {
		return nil, err
	}

	u := User{
		ID:           uuid.NewString(),
		TenantID:     tenantID,
		Email:        email,
		PasswordHash: hash,
		Role:         role,
		CreatedAt:    time.Now().UnixNano(),
	}
	if err := s.store.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	return &u, nil
}

// AuthenticateUser verifies an operator's email + password in constant time and issues a session token.
func (s *Service) AuthenticateUser(ctx context.Context, email, password string) (*User, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || password == "" {
		return nil, "", ErrUnauthorized
	}

	u, err := s.store.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			// Burn equivalent Argon2id work against a fixed salt to reduce user-enumeration timing skew.
			_ = argon2.IDKey([]byte(password), dummySHA256[:16], argonTime, argonMemory, argonThreads, argonKeyLen)
			return nil, "", ErrUnauthorized
		}
		return nil, "", err
	}

	ok, err := verifyPasswordArgon2id(password, u.PasswordHash)
	if err != nil || !ok {
		return nil, "", ErrUnauthorized
	}

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return nil, "", fmt.Errorf("tenant: generate session token: %w", err)
	}
	plainToken := "sbx_ses_" + hex.EncodeToString(rawBytes)
	tokenHash := sha256Hex(plainToken)
	now := time.Now()

	sess := Session{
		TokenHash: tokenHash,
		UserID:    u.ID,
		TenantID:  u.TenantID,
		ExpiresAt: now.Add(sessionTTL).UnixNano(),
		CreatedAt: now.UnixNano(),
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return nil, "", err
	}
	return u, plainToken, nil
}

// VerifySession validates a session token and resolves its Principal via a single-JOIN
// prepared query backed by a 10s epoch-invalidated in-memory cache.
func (s *Service) VerifySession(ctx context.Context, sessionToken string) (*Principal, error) {
	tok := stripBearer(sessionToken)
	if !strings.HasPrefix(tok, "sbx_ses_") {
		return nil, ErrUnauthorized
	}

	gotSum := sha256.Sum256([]byte(tok))
	epoch := s.store.SessionEpoch()
	nowNS := time.Now().UnixNano()

	s.sessCacheMu.RLock()
	if ent, ok := s.sessCache[gotSum]; ok && ent.epoch == epoch && nowNS < ent.cacheExpiresNS && nowNS < ent.sessionExpAtNS {
		p := ent.principal
		s.sessCacheMu.RUnlock()
		return &p, nil
	}
	s.sessCacheMu.RUnlock()

	tokenHash := hex.EncodeToString(gotSum[:])
	sess, u, ten, err := s.store.GetSessionWithUserAndTenant(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			return nil, ErrUnauthorized
		}
		return nil, err
	}
	if sess.ExpiresAt <= nowNS {
		_ = s.store.DeleteSession(ctx, tokenHash)
		return nil, ErrUnauthorized
	}

	scope := ScopeQuery
	if u.Role == "admin" && !ten.IsDemo {
		scope = ScopeAdmin
	} else if ten.IsDemo {
		scope = ScopeReadOnlyDemo
	}
	p := Principal{
		TenantID: ten.ID,
		Scope:    scope,
		UserID:   u.ID,
		Email:    u.Email,
		Role:     u.Role,
		IsDemo:   ten.IsDemo,
	}

	s.sessCacheMu.Lock()
	if len(s.sessCache) >= sessionCacheMaxSize {
		clear(s.sessCache)
	}
	s.sessCache[gotSum] = cachedSession{
		principal:      p,
		epoch:          epoch,
		sessionExpAtNS: sess.ExpiresAt,
		cacheExpiresNS: nowNS + int64(sessionCacheTTL),
	}
	s.sessCacheMu.Unlock()

	return &p, nil
}

// LogoutSession invalidates an active operator session token.
func (s *Service) LogoutSession(ctx context.Context, sessionToken string) error {
	tok := stripBearer(sessionToken)
	if tok == "" {
		return nil
	}
	return s.store.DeleteSession(ctx, sha256Hex(tok))
}

// CreateAPIKey mints a new scoped API key, persisting only its prefix and SHA-256 digest.
func (s *Service) CreateAPIKey(ctx context.Context, tenantID, name string, scope KeyScope) (plainKey string, record APIKey, err error) {
	if tenantID == "" || strings.TrimSpace(name) == "" {
		return "", APIKey{}, errors.New("tenant: tenantID and key name are required")
	}
	ten, err := s.store.GetTenant(ctx, tenantID)
	if err != nil {
		return "", APIKey{}, err
	}
	if ten.IsDemo && scope != ScopeReadOnlyDemo {
		return "", APIKey{}, fmt.Errorf("%w: demo workspace only allows readonly_demo keys", ErrForbidden)
	}
	prefixTag, err := scopeKeyPrefix(scope)
	if err != nil {
		return "", APIKey{}, err
	}

	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return "", APIKey{}, fmt.Errorf("tenant: generate api key entropy: %w", err)
	}
	plainKey = prefixTag + hex.EncodeToString(secret)
	return s.registerPlainAPIKey(ctx, uuid.NewString(), tenantID, strings.TrimSpace(name), scope, plainKey)
}

func (s *Service) registerPlainAPIKey(ctx context.Context, keyID, tenantID, name string, scope KeyScope, plainKey string) (string, APIKey, error) {
	lookupPrefix := keyLookupPrefix(plainKey)
	rec := APIKey{
		ID:        keyID,
		TenantID:  tenantID,
		Name:      name,
		Prefix:    lookupPrefix,
		KeyHash:   sha256Hex(plainKey),
		Scope:     scope,
		CreatedAt: time.Now().UnixNano(),
	}
	if err := s.store.CreateAPIKeyRecord(ctx, rec); err != nil {
		return "", APIKey{}, err
	}
	return plainKey, rec, nil
}

// VerifyAPIKey validates a scoped API key using SHA-256 + subtle.ConstantTimeCompare,
// backed by a short-TTL in-memory cache invalidated immediately on key revocation.
func (s *Service) VerifyAPIKey(ctx context.Context, bearerToken string) (*Principal, error) {
	tok := stripBearer(bearerToken)
	if len(tok) < 12 {
		_ = subtle.ConstantTimeCompare(dummySHA256, dummySHA256)
		return nil, ErrUnauthorized
	}

	gotSum := sha256.Sum256([]byte(tok))
	epoch := s.store.APIKeyEpoch()
	nowNS := time.Now().UnixNano()

	s.keyCacheMu.RLock()
	if ent, ok := s.keyCache[gotSum]; ok && ent.epoch == epoch && nowNS < ent.expiresAtNS {
		p := ent.principal
		s.keyCacheMu.RUnlock()
		return &p, nil
	}
	s.keyCacheMu.RUnlock()

	prefix := keyLookupPrefix(tok)
	candidates, err := s.store.ListAPIKeyRecordsByPrefix(ctx, prefix)
	if err != nil {
		return nil, err
	}

	if len(candidates) == 0 {
		_ = subtle.ConstantTimeCompare(gotSum[:], dummySHA256)
		return nil, ErrUnauthorized
	}

	var matched *APIKey
	for i := range candidates {
		rec := &candidates[i]
		wantBytes, decErr := hex.DecodeString(rec.KeyHash)
		if decErr != nil || len(wantBytes) != sha256.Size {
			_ = subtle.ConstantTimeCompare(gotSum[:], dummySHA256)
			continue
		}
		if subtle.ConstantTimeCompare(gotSum[:], wantBytes) == 1 && rec.RevokedAt == 0 {
			matched = rec
		}
	}
	if matched == nil {
		return nil, ErrUnauthorized
	}

	ten, err := s.store.GetTenant(ctx, matched.TenantID)
	if err != nil {
		if errors.Is(err, meta.ErrNotFound) {
			return nil, ErrUnauthorized
		}
		return nil, err
	}
	scope := matched.Scope
	if ten.IsDemo {
		scope = ScopeReadOnlyDemo
	}
	p := Principal{
		TenantID: ten.ID,
		Scope:    scope,
		KeyID:    matched.ID,
		IsDemo:   ten.IsDemo,
	}

	s.keyCacheMu.Lock()
	if len(s.keyCache) >= apiKeyCacheMaxSize {
		clear(s.keyCache)
	}
	s.keyCache[gotSum] = cachedAPIKey{
		principal:   p,
		epoch:       epoch,
		expiresAtNS: nowNS + int64(apiKeyCacheTTL),
	}
	s.keyCacheMu.Unlock()

	return &p, nil
}

// VerifyToken authenticates either a session token (sbx_ses_...) or an API key.
func (s *Service) VerifyToken(ctx context.Context, bearerToken string) (*Principal, error) {
	tok := stripBearer(bearerToken)
	if strings.HasPrefix(tok, "sbx_ses_") {
		return s.VerifySession(ctx, tok)
	}
	return s.VerifyAPIKey(ctx, tok)
}

// BootstrapSingleOrg idempotently provisions the "default" single-org workspace and bootstrap keys.
func (s *Service) BootstrapSingleOrg(ctx context.Context) (*BootstrapResult, error) {
	existing, err := s.store.GetTenantBySlug(ctx, "default")
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return nil, err
	}
	if existing != nil {
		if err := s.ensureAdminBootstrapKey(ctx, existing.ID); err != nil {
			return nil, err
		}
		return &BootstrapResult{
			Tenant:  *existing,
			Created: false,
		}, nil
	}

	ten := Tenant{
		ID:         "default",
		Slug:       "default",
		Name:       "Default Organization",
		QuotaBytes: s.cfg.TenantDiskQuotaBytes,
		IsDemo:     false,
		CreatedAt:  time.Now().UnixNano(),
	}
	if err := s.store.CreateTenant(ctx, ten); err != nil {
		return nil, err
	}

	var adminPlain string
	if tok := strings.TrimSpace(s.cfg.AdminBootstrapToken); tok != "" {
		if err := s.ensureAdminBootstrapKey(ctx, ten.ID); err != nil {
			return nil, err
		}
		adminPlain = tok
	} else {
		k, _, err := s.CreateAPIKey(ctx, ten.ID, "default-admin", ScopeAdmin)
		if err != nil {
			return nil, err
		}
		adminPlain = k
	}

	ingestPlain, _, err := s.CreateAPIKey(ctx, ten.ID, "default-ingest", ScopeIngest)
	if err != nil {
		return nil, err
	}

	return &BootstrapResult{
		Tenant:       ten,
		AdminAPIKey:  adminPlain,
		IngestAPIKey: ingestPlain,
		Created:      true,
	}, nil
}

const adminBootstrapKeyName = "admin-bootstrap-token"

func (s *Service) ensureAdminBootstrapKey(ctx context.Context, tenantID string) error {
	tok := strings.TrimSpace(s.cfg.AdminBootstrapToken)
	if tok == "" {
		return nil
	}
	existing, err := s.store.ListAPIKeysForTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	wantHash := sha256Hex(tok)
	hasActiveMatch := false
	for _, k := range existing {
		if k.RevokedAt != 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(k.KeyHash), []byte(wantHash)) == 1 {
			hasActiveMatch = true
			continue
		}
		if k.Name == adminBootstrapKeyName {
			if err := s.store.RevokeAPIKey(ctx, tenantID, k.ID); err != nil && !errors.Is(err, meta.ErrNotFound) {
				return err
			}
		}
	}
	if hasActiveMatch {
		return nil
	}
	_, _, err = s.registerPlainAPIKey(ctx, uuid.NewString(), tenantID, adminBootstrapKeyName, ScopeAdmin, tok)
	return err
}

// BootstrapDemoWorkspace idempotently provisions the read-only "demo" workspace and public showcase token.
func (s *Service) BootstrapDemoWorkspace(ctx context.Context) (*Tenant, error) {
	existing, err := s.store.GetTenantBySlug(ctx, "demo")
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return nil, err
	}

	var demoTen Tenant
	if existing != nil {
		demoTen = *existing
	} else {
		demoTen = Tenant{
			ID:         "demo",
			Slug:       "demo",
			Name:       "Demo Workspace",
			QuotaBytes: s.cfg.TenantDiskQuotaBytes,
			IsDemo:     true,
			CreatedAt:  time.Now().UnixNano(),
		}
		if err := s.store.CreateTenant(ctx, demoTen); err != nil {
			return nil, err
		}
	}

	prefix := keyLookupPrefix(DemoPublicAPIKey)
	keys, err := s.store.ListAPIKeyRecordsByPrefix(ctx, prefix)
	if err != nil {
		return nil, err
	}
	wantHash := sha256Hex(DemoPublicAPIKey)
	hasDemoKey := false
	for _, k := range keys {
		if k.TenantID == demoTen.ID && k.KeyHash == wantHash && k.RevokedAt == 0 {
			hasDemoKey = true
			break
		}
	}
	if !hasDemoKey {
		if _, _, err := s.registerPlainAPIKey(ctx, uuid.NewString(), demoTen.ID, "demo-readonly", ScopeReadOnlyDemo, DemoPublicAPIKey); err != nil {
			return nil, err
		}
	}
	return &demoTen, nil
}

// AllowIngest enforces hard per-tenant disk quotas and per-tenant byte-rate token buckets.
func (s *Service) AllowIngest(tenantID string, bytes int64, currentDiskBytes int64) error {
	if tenantID == "" {
		return ErrUnauthorized
	}
	if bytes < 0 || currentDiskBytes < 0 {
		return errors.New("tenant: ingest and disk byte counts must not be negative")
	}

	quota := s.cfg.TenantDiskQuotaBytes
	if quota <= 0 {
		quota = 10 << 30
	}
	if currentDiskBytes >= quota || bytes > quota-currentDiskBytes {
		return ErrQuotaExceeded
	}
	if !s.limiter.Allow(tenantID, bytes, time.Now()) {
		return ErrRateLimited
	}
	return nil
}

func scopeKeyPrefix(scope KeyScope) (string, error) {
	switch scope {
	case ScopeIngest:
		return "sbx_ing_", nil
	case ScopeQuery:
		return "sbx_qry_", nil
	case ScopeAdmin:
		return "sbx_adm_", nil
	case ScopeReadOnlyDemo:
		return "sbx_dem_", nil
	default:
		return "", fmt.Errorf("tenant: unsupported key scope %q", scope)
	}
}

func keyLookupPrefix(plainKey string) string {
	if len(plainKey) >= 16 {
		return plainKey[:16]
	}
	return plainKey
}

func stripBearer(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 7 && strings.EqualFold(s[:7], "bearer ") {
		return strings.TrimSpace(s[7:])
	}
	return s
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hashPasswordArgon2id(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("tenant: generate argon2 salt: %w", err)
	}
	dk := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

func verifyPasswordArgon2id(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("tenant: invalid argon2id hash encoding")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, err
	}
	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, err
	}
	if version != argon2.Version || iterations < 1 || parallelism < 1 || memory < 8 {
		return false, errors.New("tenant: invalid argon2id parameters")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	wantHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(wantHash) == 0 {
		return false, errors.New("tenant: invalid argon2id digest")
	}

	gotHash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(wantHash)))
	return subtle.ConstantTimeCompare(gotHash, wantHash) == 1, nil
}
