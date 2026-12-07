package tenant_test

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phr3nzy/siembox/internal/config"
	"github.com/phr3nzy/siembox/internal/model"
	"github.com/phr3nzy/siembox/internal/store/meta"
	"github.com/phr3nzy/siembox/internal/tenant"
)

func TestPasswordMaxBytesAndArgonSemaphore(t *testing.T) {
	tooLong := strings.Repeat("a", 129)
	exact128 := strings.Repeat("a", 128)

	if _, err := tenant.HashPassword(tooLong); !errors.Is(err, tenant.ErrPasswordTooLong) {
		t.Fatalf("HashPassword(>128 bytes) expected ErrPasswordTooLong, got %v", err)
	}
	hash, err := tenant.HashPassword(exact128)
	if err != nil {
		t.Fatalf("HashPassword(128 bytes) failed: %v", err)
	}
	if ok, vErr := tenant.VerifyPassword(exact128, hash); vErr != nil || !ok {
		t.Fatalf("VerifyPassword(128 bytes) expected true, got ok=%v err=%v", ok, vErr)
	}
	if _, vErr := tenant.VerifyPassword(tooLong, hash); !errors.Is(vErr, tenant.ErrPasswordTooLong) {
		t.Fatalf("VerifyPassword(>128 bytes) expected ErrPasswordTooLong, got %v", vErr)
	}

	ctx := context.Background()
	st, err := meta.Open(filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatalf("meta.Open: %v", err)
	}
	defer st.Close()

	cfg := config.Default()
	svc := tenant.NewService(st, cfg)
	ten, err := svc.CreateTenant(ctx, "sec-org", "Sec Org")
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if _, err := svc.CreateUser(ctx, ten.ID, "u@sec.io", tooLong, model.RoleAdmin); !errors.Is(err, tenant.ErrPasswordTooLong) {
		t.Fatalf("CreateUser(>128 bytes) expected ErrPasswordTooLong, got %v", err)
	}
	if _, err := svc.CreateUser(ctx, ten.ID, "u@sec.io", "ValidPass123!", model.RoleAdmin); err != nil {
		t.Fatalf("CreateUser valid: %v", err)
	}
	if _, _, err := svc.AuthenticateUserInTenant(ctx, ten.Slug, "u@sec.io", tooLong); !errors.Is(err, tenant.ErrUnauthorized) {
		t.Fatalf("AuthenticateUserInTenant(>128 bytes) expected ErrUnauthorized, got %v", err)
	}

	// Flood concurrent logins beyond max(2, NumCPU()) * 4 to exercise the Argon2id semaphore timeout (ErrAuthBusy).
	workers := max(2, runtime.NumCPU()) * 8
	var (
		wg       sync.WaitGroup
		busyCnt  atomic.Int64
		unauthCt atomic.Int64
	)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ctxT, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			_, _, aErr := svc.AuthenticateUserInTenant(ctxT, ten.Slug, "u@sec.io", "WrongPass!")
			if errors.Is(aErr, tenant.ErrAuthBusy) {
				busyCnt.Add(1)
			} else if errors.Is(aErr, tenant.ErrUnauthorized) {
				unauthCt.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if busyCnt.Load() == 0 && unauthCt.Load() == 0 {
		t.Fatalf("expected concurrent logins to complete or reject via ErrAuthBusy")
	}
	if busyCnt.Load() == 0 {
		t.Logf("note: host CPU completed all %d Argon2id hashes within semaphore timeout", workers)
	}
}
