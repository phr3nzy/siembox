package tenant_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func newTestTenantService(t *testing.T, modifyCfg func(*config.Config)) (*tenant.Service, *meta.Store) {
	t.Helper()
	st, err := meta.Open(filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg, err := config.Load(nil, nil)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if modifyCfg != nil {
		modifyCfg(cfg)
	}
	return tenant.NewService(st, cfg), st
}

func TestScopedAPIKeysAndRevocation(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestTenantService(t, nil)

	ten, err := svc.CreateTenant(ctx, "acme-prod", "Acme Production")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	cases := []struct {
		scope      tenant.KeyScope
		wantPrefix string
		canIngest  bool
		canQuery   bool
		canMutate  bool
	}{
		{tenant.ScopeIngest, "sbx_ing_", true, false, false},
		{tenant.ScopeQuery, "sbx_qry_", false, true, false},
		{tenant.ScopeAdmin, "sbx_adm_", true, true, true},
		{tenant.ScopeReadOnlyDemo, "sbx_dem_", false, true, false},
	}

	for _, tc := range cases {
		plain, rec, err := svc.CreateAPIKey(ctx, ten.ID, string(tc.scope)+"-key", tc.scope)
		if err != nil {
			t.Fatalf("CreateAPIKey(%s): %v", tc.scope, err)
		}
		if !strings.HasPrefix(plain, tc.wantPrefix) {
			t.Fatalf("plainKey %q missing prefix %q", plain, tc.wantPrefix)
		}
		if rec.KeyHash == "" || rec.KeyHash == plain {
			t.Fatalf("expected hashed key storage, got %q", rec.KeyHash)
		}

		// Verify raw token and "Bearer <token>" header form.
		for _, candidate := range []string{plain, "Bearer " + plain} {
			p, err := svc.VerifyAPIKey(ctx, candidate)
			if err != nil {
				t.Fatalf("VerifyAPIKey(%s): %v", tc.scope, err)
			}
			if p.TenantID != ten.ID || p.Scope != tc.scope {
				t.Fatalf("Principal = %+v, want tenant=%s scope=%s", p, ten.ID, tc.scope)
			}
			if p.CanIngest() != tc.canIngest || p.CanQuery() != tc.canQuery || p.CanMutate() != tc.canMutate {
				t.Fatalf("permissions mismatch for %s: ingest=%v query=%v mutate=%v",
					tc.scope, p.CanIngest(), p.CanQuery(), p.CanMutate())
			}
		}

		// Tampered secret sharing exact same 16-char lookup prefix must fail constant-time check.
		tampered := plain[:len(plain)-1] + "0"
		if tampered == plain {
			tampered = plain[:len(plain)-1] + "1"
		}
		if _, err := svc.VerifyAPIKey(ctx, tampered); !errors.Is(err, tenant.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized for tampered key, got %v", err)
		}

		// Revoking key must reject subsequent authentication immediately.
		if err := st.RevokeAPIKey(ctx, ten.ID, rec.ID); err != nil {
			t.Fatalf("RevokeAPIKey: %v", err)
		}
		if _, err := svc.VerifyAPIKey(ctx, plain); !errors.Is(err, tenant.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized for revoked key, got %v", err)
		}
	}

	if _, err := svc.VerifyAPIKey(ctx, "invalid-short"); !errors.Is(err, tenant.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for malformed token, got %v", err)
	}
}

func TestArgon2idUserAuthenticationAndSessions(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestTenantService(t, nil)

	ten, err := svc.CreateTenant(ctx, "sec-team", "Security Team")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}

	user, err := svc.CreateUser(ctx, ten.ID, "Alice@Example.com", "correct-horse-battery-staple", "admin")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if !strings.HasPrefix(user.PasswordHash, "$argon2id$v=19$m=65536,t=2,p=4$") {
		t.Fatalf("unexpected Argon2id hash format: %q", user.PasswordHash)
	}

	authedUser, sessionToken, err := svc.AuthenticateUser(ctx, "alice@example.com", "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("AuthenticateUser valid password: %v", err)
	}
	if authedUser.ID != user.ID || sessionToken == "" {
		t.Fatalf("AuthenticateUser returned user=%+v token=%q", authedUser, sessionToken)
	}

	p, err := svc.VerifySession(ctx, sessionToken)
	if err != nil || p.TenantID != ten.ID || p.UserID != user.ID {
		t.Fatalf("VerifySession: %+v, %v", p, err)
	}

	if _, _, err := svc.AuthenticateUser(ctx, "alice@example.com", "wrong-password"); !errors.Is(err, tenant.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on wrong password, got %v", err)
	}
	if _, _, err := svc.AuthenticateUser(ctx, "nobody@example.com", "correct-horse-battery-staple"); !errors.Is(err, tenant.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on unknown email, got %v", err)
	}
}

func TestIdempotentSingleOrgAndDemoWorkspaceBootstrap(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestTenantService(t, func(cfg *config.Config) {
		cfg.SingleOrg = true
		cfg.DemoWorkspace = true
		cfg.AdminBootstrapToken = "sbx_adm_bootstrapfixedtoken0001"
	})

	res1, err := svc.BootstrapSingleOrg(ctx)
	if err != nil {
		t.Fatalf("BootstrapSingleOrg 1: %v", err)
	}
	if !res1.Created || res1.Tenant.Slug != "default" {
		t.Fatalf("unexpected first BootstrapSingleOrg result: %+v", res1)
	}

	// Verify configured AdminBootstrapToken authenticates cleanly as ScopeAdmin on default tenant.
	pAdmin, err := svc.VerifyAPIKey(ctx, "sbx_adm_bootstrapfixedtoken0001")
	if err != nil || pAdmin.TenantID != res1.Tenant.ID || pAdmin.Scope != tenant.ScopeAdmin {
		t.Fatalf("VerifyAPIKey(AdminBootstrapToken): %+v, %v", pAdmin, err)
	}

	// Second call must be strictly idempotent.
	res2, err := svc.BootstrapSingleOrg(ctx)
	if err != nil {
		t.Fatalf("BootstrapSingleOrg 2: %v", err)
	}
	if res2.Created || res2.Tenant.ID != res1.Tenant.ID {
		t.Fatalf("BootstrapSingleOrg not idempotent: %+v vs %+v", res1, res2)
	}

	demo1, err := svc.BootstrapDemoWorkspace(ctx)
	if err != nil {
		t.Fatalf("BootstrapDemoWorkspace 1: %v", err)
	}
	if !demo1.IsDemo || demo1.Slug != "demo" {
		t.Fatalf("unexpected demo tenant: %+v", demo1)
	}
	demo2, err := svc.BootstrapDemoWorkspace(ctx)
	if err != nil {
		t.Fatalf("BootstrapDemoWorkspace 2: %v", err)
	}
	if demo2.ID != demo1.ID {
		t.Fatalf("BootstrapDemoWorkspace not idempotent: %s vs %s", demo1.ID, demo2.ID)
	}

	// Public read-only demo token must allow queries on demo workspace and forbid ingest/mutations.
	pDemo, err := svc.VerifyAPIKey(ctx, tenant.DemoPublicAPIKey)
	if err != nil {
		t.Fatalf("VerifyAPIKey(DemoPublicAPIKey): %v", err)
	}
	if pDemo.TenantID != demo1.ID || pDemo.Scope != tenant.ScopeReadOnlyDemo || !pDemo.CanQuery() || pDemo.CanIngest() || pDemo.CanMutate() {
		t.Fatalf("unexpected demo principal permissions: %+v", pDemo)
	}

	tenants, err := st.ListTenants(ctx)
	if err != nil || len(tenants) != 2 {
		t.Fatalf("expected exactly 2 tenants (default + demo), got %+v (%v)", tenants, err)
	}
}

func TestRateLimitAndDiskQuotaEnforcement(t *testing.T) {
	svc, _ := newTestTenantService(t, func(cfg *config.Config) {
		cfg.TenantDiskQuotaBytes = 10_000
		cfg.TenantIngestBytesPerSec = 1_000
		cfg.TenantIngestBurstBytes = 2_000
	})

	// 1. Hard disk quota check: currentDiskBytes (9000) + bytes (1001) > 10000 -> ErrQuotaExceeded.
	if err := svc.AllowIngest("ten-quota", 1001, 9000); !errors.Is(err, tenant.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
	// Exact boundary 9000 + 1000 == 10000 is allowed.
	if err := svc.AllowIngest("ten-quota", 1000, 9000); err != nil {
		t.Fatalf("expected exact quota boundary to pass, got %v", err)
	}

	// 2. Token-bucket burst enforcement per tenant: burst is 2000 bytes.
	if err := svc.AllowIngest("ten-rate-a", 1500, 0); err != nil {
		t.Fatalf("first 1500B should pass burst, got %v", err)
	}
	if err := svc.AllowIngest("ten-rate-a", 600, 0); !errors.Is(err, tenant.ErrRateLimited) {
		t.Fatalf("second 600B exceeding 2000B burst should return ErrRateLimited, got %v", err)
	}

	// Independent tenant B must NOT be affected by tenant A exhausting its bucket.
	if err := svc.AllowIngest("ten-rate-b", 1500, 0); err != nil {
		t.Fatalf("tenant B should have isolated token bucket, got %v", err)
	}
}

func TestBootstrapSingleOrgTokenRotation(t *testing.T) {
	ctx := context.Background()
	st, err := meta.Open(filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	oldToken := "sbx_adm_bootstraprotatedold00001"
	newToken := "sbx_adm_bootstraprotatednew00002"

	cfg1 := config.Default()
	cfg1.SingleOrg = true
	cfg1.AdminBootstrapToken = oldToken
	svc1 := tenant.NewService(st, cfg1)

	if _, err := svc1.BootstrapSingleOrg(ctx); err != nil {
		t.Fatalf("initial BootstrapSingleOrg: %v", err)
	}
	if _, err := svc1.VerifyAPIKey(ctx, oldToken); err != nil {
		t.Fatalf("VerifyAPIKey(oldToken) before rotation: %v", err)
	}

	// Simulate daemon restart with rotated AdminBootstrapToken against the same SQLite DB.
	cfg2 := config.Default()
	cfg2.SingleOrg = true
	cfg2.AdminBootstrapToken = newToken
	svc2 := tenant.NewService(st, cfg2)

	if _, err := svc2.BootstrapSingleOrg(ctx); err != nil {
		t.Fatalf("rotated BootstrapSingleOrg failed: %v", err)
	}
	pNew, err := svc2.VerifyAPIKey(ctx, newToken)
	if err != nil || pNew.Scope != tenant.ScopeAdmin {
		t.Fatalf("VerifyAPIKey(newToken) after rotation: %+v, %v", pNew, err)
	}
	if _, err := svc2.VerifyAPIKey(ctx, oldToken); !errors.Is(err, tenant.ErrUnauthorized) {
		t.Fatalf("expected old rotated bootstrap token to be revoked, got %v", err)
	}
}

func TestAllowIngestOverflowAndNegativeBytes(t *testing.T) {
	svc, _ := newTestTenantService(t, func(cfg *config.Config) {
		cfg.TenantDiskQuotaBytes = 10_000
		cfg.TenantIngestBytesPerSec = 1 << 30
		cfg.TenantIngestBurstBytes = 1 << 30
	})

	// Large int64 bytes that would wrap currentDiskBytes + bytes negative must still trigger ErrQuotaExceeded.
	if err := svc.AllowIngest("ten-overflow", math.MaxInt64, 9_000); !errors.Is(err, tenant.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on int64 overflow input, got %v", err)
	}
	if err := svc.AllowIngest("ten-overflow", math.MaxInt64-5_000, 9_000); !errors.Is(err, tenant.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on near-MaxInt64 input, got %v", err)
	}
	if err := svc.AllowIngest("ten-overflow", 0, 10_001); !errors.Is(err, tenant.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded when currentDiskBytes already exceeds quota, got %v", err)
	}
	if err := svc.AllowIngest("ten-overflow", -1, 100); err == nil {
		t.Fatalf("expected error on negative bytes, got nil")
	}
	if err := svc.AllowIngest("ten-overflow", 100, -1); err == nil {
		t.Fatalf("expected error on negative currentDiskBytes, got nil")
	}
}

func TestDemoWorkspaceKeyLockdownAndMalformedArgon2id(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestTenantService(t, func(cfg *config.Config) {
		cfg.DemoWorkspace = true
	})

	demoTen, err := svc.BootstrapDemoWorkspace(ctx)
	if err != nil {
		t.Fatalf("BootstrapDemoWorkspace: %v", err)
	}

	// 1. Principal.CanIngest must reject IsDemo regardless of Scope.
	pDemoAdmin := &tenant.Principal{
		TenantID: demoTen.ID,
		Scope:    tenant.ScopeAdmin,
		IsDemo:   true,
	}
	if pDemoAdmin.CanIngest() {
		t.Fatalf("expected Principal{IsDemo: true, Scope: admin}.CanIngest() == false")
	}

	// 2. CreateAPIKey must reject ScopeIngest, ScopeQuery, ScopeAdmin on demo tenant.
	for _, disallowed := range []tenant.KeyScope{tenant.ScopeIngest, tenant.ScopeQuery, tenant.ScopeAdmin} {
		if _, _, err := svc.CreateAPIKey(ctx, demoTen.ID, "bad-"+string(disallowed), disallowed); err == nil {
			t.Fatalf("expected CreateAPIKey(%s) on demo tenant to fail, got nil", disallowed)
		}
	}

	// 3. Even if an ingest key is raw-inserted in SQLite for demo tenant, VerifyAPIKey must force ScopeReadOnlyDemo & IsDemo=true.
	rawIngestKey := "sbx_ing_deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	sum := sha256.Sum256([]byte(rawIngestKey))
	if err := st.CreateAPIKeyRecord(ctx, model.APIKey{
		ID:        "raw-demo-ingest",
		TenantID:  demoTen.ID,
		Name:      "raw-ingest",
		Prefix:    rawIngestKey[:16],
		KeyHash:   hex.EncodeToString(sum[:]),
		Scope:     model.ScopeIngest,
		CreatedAt: time.Now().UnixNano(),
	}); err != nil {
		t.Fatalf("CreateAPIKeyRecord: %v", err)
	}

	pVerified, err := svc.VerifyAPIKey(ctx, rawIngestKey)
	if err != nil {
		t.Fatalf("VerifyAPIKey(raw demo key): %v", err)
	}
	if !pVerified.IsDemo || pVerified.Scope != tenant.ScopeReadOnlyDemo || pVerified.CanIngest() || pVerified.CanMutate() {
		t.Fatalf("expected forced readonly_demo & CanIngest()==false, got %+v", pVerified)
	}

	// 4. Malformed Argon2id parameters (e.g. t=0, p=0, m<8, wrong version) must fail safely without panicking.
	badHashes := []struct {
		email string
		hash  string
	}{
		{"zero-t@example.com", "$argon2id$v=19$m=65536,t=0,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"zero-p@example.com", "$argon2id$v=19$m=65536,t=2,p=0$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"low-m@example.com", "$argon2id$v=19$m=4,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		{"bad-v@example.com", "$argon2id$v=18$m=65536,t=2,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	}
	for i, bh := range badHashes {
		if err := st.CreateUser(ctx, model.User{
			ID:           "bad-u-" + string(rune('a'+i)),
			TenantID:     demoTen.ID,
			Email:        bh.email,
			PasswordHash: bh.hash,
			Role:         "viewer",
			CreatedAt:    time.Now().UnixNano(),
		}); err != nil {
			t.Fatalf("CreateUser(%s): %v", bh.email, err)
		}
		if _, _, err := svc.AuthenticateUser(ctx, bh.email, "password"); !errors.Is(err, tenant.ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized for malformed hash %s, got %v", bh.email, err)
		}
	}
}

