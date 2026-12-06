// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package xkms

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous/continuoustest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

func newVerdictStore(t *testing.T) *continuous.Store {
	t.Helper()
	store, err := continuous.NewStore(continuous.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store
}

// verdictTenantContext returns a context whose caller belongs to tenant.
func verdictTenantContext(tenant string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{TenantID: tenant})
}

// verdictSource returns a fixed quote request for every device.
type verdictSource struct{}

func (verdictSource) Collect(_ context.Context, _, _ string, _ []byte) (*appraisal.AppraiseQuoteRequest, error) {
	return &appraisal.AppraiseQuoteRequest{AKCertificatePEM: continuoustest.CertificatePEM()}, nil
}

// verdictAppraiser verifies every quote while verified is true.
type verdictAppraiser struct{ verified bool }

func (a verdictAppraiser) AppraiseQuote(_ context.Context, _ string, _ *appraisal.AppraiseQuoteRequest) (*appraisal.AttestationResult, error) {
	return &appraisal.AttestationResult{Verified: a.verified}, nil
}

// verdictClock hands out strictly increasing times.
type verdictClock struct{ now time.Time }

func (c *verdictClock) Now() time.Time {
	c.now = c.now.Add(time.Second)
	return c.now
}

func newVerdictService(t *testing.T, withEngine bool, verified bool) (*XKMSService, *continuous.Store) {
	t.Helper()
	store := newVerdictStore(t)
	var engine *continuous.Engine
	if withEngine {
		clock := &verdictClock{now: time.Unix(1_700_000_000, 0)}
		var err error
		engine, err = continuous.NewEngine(continuous.Config{EnrolledKeys: continuoustest.EnrolledKeys{},
			Store:     store,
			Source:    verdictSource{},
			Appraiser: verdictAppraiser{verified: verified},
			Now:       clock.Now,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
	}
	svc := &XKMSService{}
	svc.SetContinuousAttestation(engine, store)
	return svc, store
}

func TestAttestationVerdicts_NotConfigured(t *testing.T) {
	svc := &XKMSService{}
	ctx := verdictTenantContext("tenant-a")
	req := &transport.AttestationVerdictRequest{DeviceID: "dev-1"}
	if _, err := svc.ReattestDevice(ctx, req); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Reattest: got %v, want ErrNotConfigured", err)
	}
}

func TestAttestationVerdicts_StoreWithoutEngine(t *testing.T) {
	svc, store := newVerdictService(t, false, true)
	ctx := verdictTenantContext("tenant-a")
	req := &transport.AttestationVerdictRequest{DeviceID: "dev-1"}
	if _, err := svc.ReattestDevice(ctx, req); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Reattest: got %v, want ErrNotConfigured", err)
	}
	var notFound *continuous.VerdictNotFoundError
	if _, err := store.LatestVerdict(ctx, "tenant-a", "dev-1"); !errors.As(err, &notFound) {
		t.Fatalf("store after a refused re-attest: got %v, want VerdictNotFoundError", err)
	}
}

func TestAttestationVerdicts_EmptyDeviceID(t *testing.T) {
	svc, _ := newVerdictService(t, true, true)
	ctx := verdictTenantContext("tenant-a")
	var inputErr *continuous.InputError
	if _, err := svc.ReattestDevice(ctx, &transport.AttestationVerdictRequest{}); !errors.As(err, &inputErr) {
		t.Fatalf("Reattest: got %v, want InputError", err)
	}
	if _, err := svc.ReattestDevice(ctx, nil); !errors.As(err, &inputErr) {
		t.Fatalf("Reattest nil: got %v, want InputError", err)
	}
}

func TestAttestationVerdicts_ReattestAndLatest(t *testing.T) {
	svc, store := newVerdictService(t, true, true)
	ctx := verdictTenantContext("tenant-a")
	req := &transport.AttestationVerdictRequest{DeviceID: "dev-1"}

	first, err := svc.ReattestDevice(ctx, req)
	if err != nil {
		t.Fatalf("Reattest 1: %v", err)
	}
	if !first.Verified || first.Tenant != "tenant-a" || first.DeviceID != "dev-1" {
		t.Fatalf("Reattest 1: got %+v", first)
	}
	second, err := svc.ReattestDevice(ctx, req)
	if err != nil {
		t.Fatalf("Reattest 2: %v", err)
	}
	if !second.At.After(first.At) {
		t.Fatalf("Reattest 2 at %v is not after %v", second.At, first.At)
	}

	// Each re-attestation's verdict is the one the engine stored.
	latest, err := store.LatestVerdict(ctx, "tenant-a", "dev-1")
	if err != nil {
		t.Fatalf("LatestVerdict: %v", err)
	}
	if !latest.At.Equal(second.At) {
		t.Fatalf("LatestVerdict at %v, want %v", latest.At, second.At)
	}
	list, err := store.ListVerdicts(ctx, "tenant-a", "dev-1")
	if err != nil {
		t.Fatalf("ListVerdicts: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("ListVerdicts: got %d verdicts, want 2", len(list))
	}
}

func TestAttestationVerdicts_UnverifiedDevice(t *testing.T) {
	svc, _ := newVerdictService(t, true, false)
	ctx := verdictTenantContext("tenant-a")
	v, err := svc.ReattestDevice(ctx, &transport.AttestationVerdictRequest{DeviceID: "dev-1"})
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if v.Verified || v.Cause == "" {
		t.Fatalf("Reattest: got %+v, want an unverified verdict with a cause", v)
	}
}

func TestAttestationVerdicts_TenantIsolation(t *testing.T) {
	svc, store := newVerdictService(t, true, true)
	req := &transport.AttestationVerdictRequest{DeviceID: "dev-1"}
	v, err := svc.ReattestDevice(verdictTenantContext("tenant-a"), req)
	if err != nil {
		t.Fatalf("Reattest as tenant A: %v", err)
	}
	if v.Tenant != "tenant-a" {
		t.Fatalf("Reattest as tenant A: verdict tenant %q", v.Tenant)
	}

	ctxB := verdictTenantContext("tenant-b")
	var notFound *continuous.VerdictNotFoundError
	if _, err := store.LatestVerdict(ctxB, "tenant-b", "dev-1"); !errors.As(err, &notFound) {
		t.Fatalf("tenant B's verdicts: got %v, want VerdictNotFoundError", err)
	}
	b, err := svc.ReattestDevice(ctxB, req)
	if err != nil {
		t.Fatalf("Reattest as tenant B: %v", err)
	}
	if b.Tenant != "tenant-b" {
		t.Fatalf("Reattest as tenant B: verdict tenant %q", b.Tenant)
	}
	list, err := store.ListVerdicts(ctxB, "tenant-a", "dev-1")
	if err != nil || len(list) != 1 {
		t.Fatalf("tenant A's verdicts after tenant B re-attests: %d, %v; want 1", len(list), err)
	}
}

// spySource counts the quotes the engine collects through it.
type spySource struct{ collects atomic.Int32 }

func (s *spySource) Collect(_ context.Context, _, _ string, _ []byte) (*appraisal.AppraiseQuoteRequest, error) {
	s.collects.Add(1)
	return &appraisal.AppraiseQuoteRequest{AKCertificatePEM: continuoustest.CertificatePEM()}, nil
}

// verdictAuthorizer grants exactly grants through an RBAC-backed Authorizer.
func verdictAuthorizer(grants ...string) *auth.Authorizer {
	granted := grantedRBAC{recordingRBAC: &recordingRBAC{}, grants: map[string]bool{}}
	for _, g := range grants {
		granted.grants[g] = true
	}
	return auth.NewAuthorizer(granted)
}

// TestAttestationVerdicts_PermissionBeforeSubsystem: a caller without the
// verdict permission gets the permission refusal, never a subsystem error,
// and the re-attestation engine is never driven (Codex P1 on #2111).
func TestAttestationVerdicts_PermissionBeforeSubsystem(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "viewer", TenantID: "tenant-a"})
	req := &transport.AttestationVerdictRequest{DeviceID: "dev-1"}

	unconfigured := &XKMSService{}
	unconfigured.SetAuthorizer(verdictAuthorizer())

	spy := &spySource{}
	store := newVerdictStore(t)
	clock := &verdictClock{now: time.Unix(1_700_000_000, 0)}
	engine, err := continuous.NewEngine(continuous.Config{EnrolledKeys: continuoustest.EnrolledKeys{},
		Store:     store,
		Source:    spy,
		Appraiser: verdictAppraiser{verified: true},
		Now:       clock.Now,
	})
	require.NoError(t, err)
	configured := &XKMSService{}
	configured.SetContinuousAttestation(engine, store)
	configured.SetAuthorizer(verdictAuthorizer())

	for name, svc := range map[string]*XKMSService{"unconfigured": unconfigured, "configured": configured} {
		calls := map[string]func(*transport.AttestationVerdictRequest) error{
			"attestation_verdicts:create": func(r *transport.AttestationVerdictRequest) error {
				_, err := svc.ReattestDevice(ctx, r)
				return err
			},
		}
		for perm, call := range calls {
			for _, r := range []*transport.AttestationVerdictRequest{req, {}, nil} {
				err := call(r)
				require.ErrorIs(t, err, errGrantMissing, "%s %s", name, perm)
				assert.NotErrorIs(t, err, ErrNotConfigured, "%s %s", name, perm)
				var refusal *VerdictPermissionError
				require.ErrorAs(t, err, &refusal, "%s %s", name, perm)
				assert.Equal(t, perm, refusal.Permission, "%s", name)
				assert.Contains(t, refusal.Error(), perm, "%s", name)
			}
		}
	}
	assert.Zero(t, spy.collects.Load(), "a refused caller must not drive the engine")

	_, err = store.LatestVerdict(ctx, "tenant-a", "dev-1")
	var notFound *continuous.VerdictNotFoundError
	require.ErrorAs(t, err, &notFound, "a refused re-attest must not record a verdict")

	configured.SetAuthorizer(verdictAuthorizer("attestation_verdicts:create"))
	_, err = configured.ReattestDevice(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, int32(1), spy.collects.Load())
}
