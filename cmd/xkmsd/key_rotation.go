package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// keyRotationTicker is the part of xkms.KeyRotator the host loop drives.
type keyRotationTicker interface {
	Tick(ctx context.Context, now time.Time) (*xkms.KeyRotationTick, error)
}

// startKeyRotator ticks svc's key rotator every interval until ctx ends, and
// returns a stop function that waits for the loop to exit. A nil service or
// a non-positive interval starts nothing.
func startKeyRotator(ctx context.Context, svc *xkms.XKMSService, interval time.Duration, logger *slog.Logger) (stop func()) {
	if svc == nil || interval <= 0 {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	ticker := time.NewTicker(interval)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		runKeyRotator(ctx, xkms.NewKeyRotator(svc), ticker.C, logger)
	}()
	logger.Info("Key rotator started", slog.Duration("interval", interval))
	return func() {
		cancel()
		<-done
	}
}

// runKeyRotator calls r.Tick for each time received on ticks until ctx ends.
// It returns early when the service has no key policy store.
func runKeyRotator(ctx context.Context, r keyRotationTicker, ticks <-chan time.Time, logger *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticks:
			tick, err := r.Tick(ctx, now)
			if errors.Is(err, xkms.ErrKeyPoliciesNotConfigured) {
				logger.Info("Key rotator stopped: key policies are not configured")
				return
			}
			if err != nil {
				logger.Warn("Key rotation tick failed", slog.Any("error", err))
				continue
			}
			logKeyRotationTick(tick, logger)
		}
	}
}

// logKeyRotationTick logs a tick's rotations and failures; an idle tick logs nothing.
func logKeyRotationTick(tick *xkms.KeyRotationTick, logger *slog.Logger) {
	if tick == nil || tick.Rotated+tick.Failed == 0 {
		return
	}
	logger.Info("Key rotation tick", slog.Int("rotated", tick.Rotated), slog.Int("skipped", tick.Skipped), slog.Int("failed", tick.Failed))
	for _, res := range tick.Results {
		if res.Error != "" {
			logger.Warn("Key rotation failed", slog.String("tenant", res.TenantID), slog.String("backend", res.Backend), slog.String("key_id", res.KeyID), slog.String("error", res.Error))
		}
	}
}
