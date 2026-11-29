package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

type fakeKeyRotator struct {
	calls chan time.Time
	err   error
}

func (f *fakeKeyRotator) Tick(_ context.Context, now time.Time) (*xkms.KeyRotationTick, error) {
	f.calls <- now
	if f.err != nil {
		return nil, f.err
	}
	return &xkms.KeyRotationTick{Rotated: 1}, nil
}

func TestRunKeyRotator_TicksEachTimeUntilContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &fakeKeyRotator{calls: make(chan time.Time, 2), err: nil}
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runKeyRotator(ctx, r, ticks, discardLogger())
	}()

	first := time.Unix(1_000, 0)
	second := first.Add(time.Minute)
	ticks <- first
	require.Equal(t, first, <-r.calls)
	ticks <- second
	require.Equal(t, second, <-r.calls)

	cancel()
	<-done
}

func TestRunKeyRotator_KeepsTickingAfterAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &fakeKeyRotator{calls: make(chan time.Time, 2), err: fmt.Errorf("backend down")}
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runKeyRotator(ctx, r, ticks, discardLogger())
	}()

	ticks <- time.Unix(1, 0)
	<-r.calls
	ticks <- time.Unix(2, 0)
	<-r.calls
	cancel()
	<-done
}

func TestRunKeyRotator_StopsWithoutPolicyStore(t *testing.T) {
	r := &fakeKeyRotator{calls: make(chan time.Time, 1), err: fmt.Errorf("wrapped: %w", xkms.ErrKeyPoliciesNotConfigured)}
	ticks := make(chan time.Time, 1)
	ticks <- time.Unix(1, 0)
	runKeyRotator(context.Background(), r, ticks, discardLogger())
	require.Len(t, r.calls, 1)
}

func TestStartKeyRotator_DisabledStartsNothing(t *testing.T) {
	stop := startKeyRotator(context.Background(), nil, time.Minute, discardLogger())
	stop()
	stop = startKeyRotator(context.Background(), &xkms.XKMSService{}, 0, discardLogger())
	stop()
}
