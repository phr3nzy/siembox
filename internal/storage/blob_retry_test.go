package storage

import (
	"context"
	"testing"
	"time"
)

func TestS3SleepRetryDoesNotOverflow(t *testing.T) {
	s := &S3Store{retryBaseDelay: 50 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, attempt := range []int{-1, 0, 10, 35, 63, 100} {
		if err := s.sleepRetry(ctx, attempt, ""); err != context.Canceled {
			t.Fatalf("attempt=%d expected context.Canceled without panic, got %v", attempt, err)
		}
	}
}
