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
	"crypto"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

var testPinnedDigest = strings.Repeat("0f", 32)

// policyAuthzService is deviceAuthzService on the software backend, whose
// keys are tenant-scoped, granting perms to tenant-1's caller "admin".
func policyAuthzService(t *testing.T, perms ...string) (*XKMSService, context.Context) {
	t.Helper()
	svc := setupDeriveService(t)
	grants := map[string]bool{}
	for _, p := range perms {
		grants[p] = true
	}
	svc.SetAuthorizer(auth.NewAuthorizer(&grantSetRBAC{grants: grants}))
	t.Cleanup(func() { svc.SetAuthorizer(nil) })
	reg, err := devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetDeviceRegistry(reg)
	t.Cleanup(func() { svc.SetDeviceRegistry(nil) })
	return svc, auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin", TenantID: "tenant-1"})
}

// policyKeyOf returns the caller's tenant's pinned policy key.
func policyKeyOf(t *testing.T, svc *XKMSService, ctx context.Context) crypto.PublicKey {
	t.Helper()
	resp, err := svc.DeviceSharePolicyKey(ctx)
	require.NoError(t, err)
	assert.Equal(t, devicereg.PolicyAlgorithmEd25519, resp.Algorithm)
	pub, err := x509.ParsePKIXPublicKey(resp.PublicKey)
	require.NoError(t, err)
	return pub
}

func asSigned(p *transport.SignedDeviceSharePolicy) *devicereg.SignedPolicy {
	return &devicereg.SignedPolicy{Statement: p.Statement, Signature: p.Signature}
}

func setPolicyRequest(apps ...string) *transport.SetDeviceSharePolicyRequest {
	return &transport.SetDeviceSharePolicyRequest{Policy: transport.DeviceSharePolicy{
		Applications:  apps,
		PinnedDigests: []string{testPinnedDigest},
	}}
}

// TestDeviceSharePolicy_SetFetchVerify holds that a device:share holder's
// write is served signed to any identity of the tenant as the exact bytes
// signed, verifies with the pinned key, and that each write raises the
// serial and is audited.
func TestDeviceSharePolicy_SetFetchVerify(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	t.Cleanup(func() { svc.SetAuditLogger(nil) })

	first, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("b", "a"))
	require.NoError(t, err)
	ev := rec.LastEvent()
	require.NotNil(t, ev)
	assert.Equal(t, auditActionSetDeviceSharePolicy, ev.Action)
	assert.Equal(t, "1", ev.Details["serial"])
	assert.Equal(t, "admin", ev.Subject)

	second, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("c"))
	require.NoError(t, err)
	assert.Equal(t, "2", rec.LastEvent().Details["serial"])

	// A reader holding no device permission at all fetches it.
	reader := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "reader", TenantID: "tenant-1"})
	got, err := svc.FetchDeviceSharePolicy(reader)
	require.NoError(t, err)
	assert.Equal(t, second.Statement, got.Statement, "served as the exact bytes signed")

	pub := policyKeyOf(t, svc, reader)
	st, err := devicereg.VerifyPolicy(pub, asSigned(got), "tenant-1", 1)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), st.Serial)
	assert.Equal(t, []string{"c"}, st.Policy.Applications)
	assert.Equal(t, devicereg.PolicyAlgorithmEd25519, st.Algorithm)

	firstSt, err := devicereg.VerifyPolicy(pub, asSigned(first), "tenant-1", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, firstSt.Policy.Applications)
	_, err = devicereg.VerifyPolicy(pub, asSigned(first), "tenant-1", 2)
	assert.ErrorIs(t, err, devicereg.ErrPolicyRollback, "a lower serial fails")

	changed := asSigned(got)
	changed.Statement = append([]byte(nil), got.Statement...)
	changed.Statement[len(changed.Statement)-2] ^= 0x01
	_, err = devicereg.VerifyPolicy(pub, changed, "tenant-1", 0)
	assert.Error(t, err, "a changed byte fails")
}

// TestDeviceSharePolicy_RequiresDeviceShare holds that a caller without
// device:share cannot write: nothing is stored and no key is created.
func TestDeviceSharePolicy_RequiresDeviceShare(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDevicePair, permDeviceRevoke, permDeviceSync)

	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	requireDenied(t, err)

	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
	_, err = svc.DeviceSharePolicyKey(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
}

// TestDeviceSharePolicy_TenantIsolation holds that another tenant's caller
// reads nothing of the tenant's policy, and that its own key does not verify
// the tenant's statement.
func TestDeviceSharePolicy_TenantIsolation(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	signed, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)

	other := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin", TenantID: "tenant-2"})
	_, err = svc.FetchDeviceSharePolicy(other)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
	_, err = svc.DeviceSharePolicyKey(other)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)

	_, err = svc.SetDeviceSharePolicy(other, setPolicyRequest("z"))
	require.NoError(t, err)
	otherPub := policyKeyOf(t, svc, other)
	assert.NotEqual(t, policyKeyOf(t, svc, ctx), otherPub, "the key is per tenant")
	_, err = devicereg.VerifyPolicy(otherPub, asSigned(signed), "tenant-1", 0)
	assert.ErrorIs(t, err, devicereg.ErrPolicySignature, "another tenant's key fails")

	got, err := svc.FetchDeviceSharePolicy(other)
	require.NoError(t, err)
	st, err := devicereg.VerifyPolicy(otherPub, asSigned(got), "tenant-2", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"z"}, st.Policy.Applications)
}

// TestDeviceSharePolicy_Unauthenticated holds that a context without an
// identity reads and writes nothing.
func TestDeviceSharePolicy_Unauthenticated(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)

	_, err = svc.FetchDeviceSharePolicy(context.Background())
	assert.ErrorIs(t, err, auth.ErrUnauthenticated)
	_, err = svc.DeviceSharePolicyKey(context.Background())
	assert.ErrorIs(t, err, auth.ErrUnauthenticated)
	_, err = svc.SetDeviceSharePolicy(context.Background(), setPolicyRequest("a"))
	assert.ErrorIs(t, err, auth.ErrUnauthenticated)
}

// TestDeviceSharePolicy_Refusals holds that a malformed request, a missing
// registry and a failed audit write are refused.
func TestDeviceSharePolicy_Refusals(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)

	_, err := svc.SetDeviceSharePolicy(ctx, nil)
	assert.ErrorIs(t, err, ErrNilConfig)
	_, err = svc.SetDeviceSharePolicy(ctx, &transport.SetDeviceSharePolicyRequest{Policy: transport.DeviceSharePolicy{PinnedDigests: []string{"nothex"}}})
	assert.ErrorIs(t, err, devicereg.ErrInvalidPolicy)

	svc.SetAuditLogger(&audittest.Failing{Err: errors.New("sink down")})
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	assert.Error(t, err, "an unaudited write is refused")
	svc.SetAuditLogger(nil)

	svc.SetDeviceRegistry(nil)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	assert.ErrorIs(t, err, ErrNotConfigured)
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, ErrNotConfigured)
}

// TestDeviceSharePolicy_KeyIsReserved holds that the policy key has its one
// use: no caller reaches it by name to sign, export or create it.
func TestDeviceSharePolicy_KeyIsReserved(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)

	for _, ref := range []string{DeviceSharePolicyKeyID, strings.ToUpper(DeviceSharePolicyKeyID), "tenant-1/" + DeviceSharePolicyKeyID} {
		assert.ErrorIs(t, refuseReservedKey(ref), errReservedKey, ref)
	}
	_, err = svc.Sign(ctx, &transport.SignRequest{KeyID: DeviceSharePolicyKeyID, Data: []byte("x")})
	assert.ErrorIs(t, err, errReservedKey)
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{KeyID: DeviceSharePolicyKeyID, Algorithm: "ed25519"})
	assert.ErrorIs(t, err, errReservedKey)
}

// TestDeviceSharePolicy_ConcurrentWritersLeaveOne holds that writers at once
// leave one policy and one serial: each write either wins or is refused as
// lost, and the serial counts the winners.
func TestDeviceSharePolicy_ConcurrentWritersLeaveOne(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	const writers = 8
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		wins int
	)
	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest(string(rune('a'+i))))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, devicereg.ErrPolicyConflict):
			default:
				t.Errorf("SetDeviceSharePolicy = %v; want nil or ErrPolicyConflict", err)
			}
		}(i)
	}
	wg.Wait()
	require.GreaterOrEqual(t, wins, 1)
	got, err := svc.FetchDeviceSharePolicy(ctx)
	require.NoError(t, err)
	st, err := devicereg.VerifyPolicy(policyKeyOf(t, svc, ctx), asSigned(got), "tenant-1", 0)
	require.NoError(t, err)
	assert.Equal(t, uint64(wins), st.Serial)
}
