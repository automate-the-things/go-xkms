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
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	auditActionSetDeviceSharePolicy = "set_device_share_policy"
	deviceSharePolicyPhaseAttempt   = "attempt"
	deviceSharePolicyPhaseCommit    = "commit"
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
	// A policy write needs an audit sink.
	svc.SetAuditLogger(&audittest.Recorder{})
	t.Cleanup(func() { svc.SetAuditLogger(nil) })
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
	st, err := devicereg.VerifyPolicy(pub, asSigned(got), "tenant-1", 1, nil)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), st.Serial)
	assert.Equal(t, []string{"c"}, st.Policy.Applications)
	assert.Equal(t, devicereg.PolicyAlgorithmEd25519, st.Algorithm)

	firstSt, err := devicereg.VerifyPolicy(pub, asSigned(first), "tenant-1", 0, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, firstSt.Policy.Applications)
	_, err = devicereg.VerifyPolicy(pub, asSigned(first), "tenant-1", 2, nil)
	assert.ErrorIs(t, err, devicereg.ErrPolicyRollback, "a lower serial fails")

	changed := asSigned(got)
	changed.Statement = append([]byte(nil), got.Statement...)
	changed.Statement[len(changed.Statement)-2] ^= 0x01
	_, err = devicereg.VerifyPolicy(pub, changed, "tenant-1", 0, nil)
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
	_, err = devicereg.VerifyPolicy(otherPub, asSigned(signed), "tenant-1", 0, nil)
	assert.ErrorIs(t, err, devicereg.ErrPolicySignature, "another tenant's key fails")

	got, err := svc.FetchDeviceSharePolicy(other)
	require.NoError(t, err)
	st, err := devicereg.VerifyPolicy(otherPub, asSigned(got), "tenant-2", 0, nil)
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

	for _, ref := range []string{deviceSharePolicyKeyID, strings.ToUpper(deviceSharePolicyKeyID), "tenant-1/" + deviceSharePolicyKeyID} {
		assert.ErrorIs(t, refuseReservedKey(ref), errReservedKey, ref)
	}
	_, err = svc.Sign(ctx, &transport.SignRequest{KeyID: deviceSharePolicyKeyID, Data: []byte("x")})
	assert.ErrorIs(t, err, errReservedKey)
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{KeyID: deviceSharePolicyKeyID, Algorithm: "ed25519"})
	assert.ErrorIs(t, err, errReservedKey)
	_, err = svc.ImportKey(ctx, &transport.ImportKeyRequest{KeyID: deviceSharePolicyKeyID, KeyType: "ed25519"})
	assert.ErrorIs(t, err, errReservedKey, "import to the reserved name")
	_, err = svc.UnwrapKeyByID(ctx, &transport.UnwrapKeyByIDRequest{
		UnwrappingKeyID:      "kek",
		UnwrappingKeyBackend: "software",
		Algorithm:            "RSAES_OAEP_SHA_256",
		TargetKeyID:          deviceSharePolicyKeyID,
		TargetKeyBackend:     "software",
		WrappedKey:           []byte("x"),
	})
	assert.ErrorIs(t, err, errReservedKey, "unwrap to the reserved name")
	_, err = svc.CopyKey(ctx, &transport.CopyKeyRequest{SourceKeyID: "src", DestKeyID: deviceSharePolicyKeyID})
	assert.ErrorIs(t, err, errReservedKey, "copy to the reserved name")
	assert.ErrorIs(t, refuseReservedDestination(&types.KeyAttributes{CN: deviceSharePolicyKeyID}), errReservedKey)
	assert.NoError(t, refuseReservedDestination(nil))
}

// TestDeviceSharePolicy_EmbeddedAPIRefusesReservedKey holds that the
// package-level key access and signing functions an embedded caller uses
// refuse the policy key by name, as the service does.
func TestDeviceSharePolicy_EmbeddedAPIRefusesReservedKey(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)

	attrs := &types.KeyAttributes{CN: deviceSharePolicyKeyID, KeyAlgorithm: x509.Ed25519}
	_, err = Signer(ctx, attrs)
	assert.ErrorIs(t, err, errReservedKey, "Signer")
	_, err = Key(ctx, attrs)
	assert.ErrorIs(t, err, errReservedKey, "Key")
	_, err = Decrypter(ctx, attrs)
	assert.ErrorIs(t, err, errReservedKey, "Decrypter")
	for _, kid := range []string{deviceSharePolicyKeyID, "software:signing:ed25519:" + deviceSharePolicyKeyID} {
		_, err = Sign(ctx, kid, []byte("x"), nil)
		assert.ErrorIs(t, err, errReservedKey, "Sign %s", kid)
		_, err = SignerByID(ctx, kid)
		assert.ErrorIs(t, err, errReservedKey, "SignerByID %s", kid)
		_, err = KeyByID(ctx, kid)
		assert.ErrorIs(t, err, errReservedKey, "KeyByID %s", kid)
		_, err = DecrypterByID(ctx, kid)
		assert.ErrorIs(t, err, errReservedKey, "DecrypterByID %s", kid)
	}
}

// TestDeviceSharePolicy_EmbeddedTLSAndDeleteRefuseReservedKey holds that the
// package-level TLS certificate helpers and deletion functions refuse the
// policy key by name, so it is neither reachable as a TLS private key nor
// removed under its provisioning record.
func TestDeviceSharePolicy_EmbeddedTLSAndDeleteRefuseReservedKey(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)

	attrs := &types.KeyAttributes{CN: deviceSharePolicyKeyID, KeyAlgorithm: x509.Ed25519}
	_, err = TLSCertificate(ctx, attrs)
	assert.ErrorIs(t, err, errReservedKey, "TLSCertificate")
	assert.ErrorIs(t, DeleteKey(ctx, attrs), errReservedKey, "DeleteKey")
	for _, kid := range []string{deviceSharePolicyKeyID, "software:signing:ed25519:" + deviceSharePolicyKeyID} {
		_, err = TLSCertificateByID(ctx, kid)
		assert.ErrorIs(t, err, errReservedKey, "TLSCertificateByID %s", kid)
		assert.ErrorIs(t, DeleteKeyByID(ctx, kid), errReservedKey, "DeleteKeyByID %s", kid)
	}
	// The key is still there: a later write signs with it.
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("b"))
	require.NoError(t, err)
}

// TestDeviceSharePolicy_ConcurrentWritersLeaveOne holds that writers at once
// leave one policy and one serial: each write either wins or is refused as
// lost, and the serial counts the winners.
func TestDeviceSharePolicy_ConcurrentWritersLeaveOne(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	// The first write provisions the key; the race is on an update.
	kv := &policyBarrierKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	reg, err := devicereg.NewRegistry(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc.SetDeviceRegistry(reg)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("first"))
	require.NoError(t, err)

	// Each policy write waits for the other before it reaches the store,
	// so both have read serial 1 when either writes.
	const writers = 2
	kv.arm(writers)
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
	assert.Equal(t, 1, wins, "one of two overlapping writers wins")
	assert.Equal(t, uint64(2), currentPolicySerial(t, svc, ctx), "the serial advances once")
}

// policyBarrierKV is a memory KV store that, once armed for n writers,
// holds each policy write until n have arrived or a second has passed.
type policyBarrierKV struct {
	*qrdbsdk.MemoryKVStore
	mu      sync.Mutex
	waiting int
	release chan struct{}
}

func (k *policyBarrierKV) arm(n int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.waiting = n
	k.release = make(chan struct{})
}

func (k *policyBarrierKV) wait(value []byte) {
	if !bytes.Contains(value, []byte(`"statement"`)) {
		return
	}
	k.mu.Lock()
	release := k.release
	if release == nil {
		k.mu.Unlock()
		return
	}
	k.waiting--
	if k.waiting == 0 {
		close(release)
		k.release = nil
	}
	k.mu.Unlock()
	select {
	case <-release:
	case <-time.After(time.Second):
	}
}

func (k *policyBarrierKV) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	k.wait(value)
	return k.MemoryKVStore.PutIfAbsent(ctx, key, value)
}

func (k *policyBarrierKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	k.wait(next)
	return k.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
}

// plantKey creates the Ed25519 key name in the caller's tenant's view of
// the default backend directly, as a key the policy service did not
// provision.
func plantKey(t *testing.T, svc *XKMSService, ctx context.Context, name string) (Backend, *types.KeyAttributes) {
	t.Helper()
	b, backendName, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	require.NoError(t, err)
	attrs, err := buildKeyAttributes(&transport.GenerateKeyRequest{KeyID: name, KeyType: "signing", Algorithm: "ed25519"}, backendName, b.Type())
	require.NoError(t, err)
	_, err = generateKeyWithAttributes(ctx, b, backendName, attrs)
	require.NoError(t, err)
	stored, err := findKeyAttrs(ctx, b, name)
	require.NoError(t, err)
	return b, stored
}

// currentPolicySerial returns the serial of the caller's tenant's policy.
func currentPolicySerial(t *testing.T, svc *XKMSService, ctx context.Context) uint64 {
	t.Helper()
	got, err := svc.FetchDeviceSharePolicy(ctx)
	require.NoError(t, err)
	st, err := devicereg.DecodeStatement(got.Statement)
	require.NoError(t, err)
	return st.Serial
}

// TestDeviceSharePolicy_UnexplainedKeyIsRefused holds that a key already
// under the policy key's name, which no provisioning record names, is
// refused and not adopted: nothing is published.
func TestDeviceSharePolicy_UnexplainedKeyIsRefused(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	plantKey(t, svc, ctx, deviceSharePolicyKeyID)

	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
	_, err = svc.DeviceSharePolicyKey(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
	_, err = svc.devices.load().ProvisionedPolicyKey(ctx, "tenant-1")
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyNotProvisioned, "the planted key is not recorded")
}

// TestDeviceSharePolicy_RecordedKeyGoneFailsClosed holds that a write after
// the recorded key is gone fails, creates no other key, and leaves the
// policy and its pin unchanged.
// An exportable key is never used as the tenant's policy key, even when a
// provisioning record names it with its public key: the policy key is never
// exported.
func TestDeviceSharePolicy_ExportableRecordedKeyIsRefused(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	b, backendName, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	require.NoError(t, err)
	attrs, err := buildKeyAttributes(&transport.GenerateKeyRequest{KeyID: deviceSharePolicyKeyID, KeyType: "signing", Algorithm: "ed25519"}, backendName, b.Type())
	require.NoError(t, err)
	attrs.Exportable = true
	_, err = generateKeyWithAttributes(ctx, b, backendName, attrs)
	require.NoError(t, err)
	stored, err := findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	require.NoError(t, err)
	require.True(t, stored.Exportable, "the planted key is exportable")
	signer, err := b.Signer(ctx, stored)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	require.NoError(t, svc.devices.load().RecordPolicyKey(ctx, devicepolicykey.ProvisioningGrant(), "tenant-1",
		&devicereg.PolicyKey{Backend: backendName, KeyID: deviceSharePolicyKeyID, PublicKey: der}))

	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
}

// A record that names a key other than the reserved policy key is never
// used to sign, even when that key exists with the recorded public key.
func TestDeviceSharePolicy_RecordNamingAnotherKeyIsRefused(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	b, backendName, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	require.NoError(t, err)
	attrs, err := buildKeyAttributes(&transport.GenerateKeyRequest{KeyID: "user-signing-key", KeyType: "signing", Algorithm: "ed25519"}, backendName, b.Type())
	require.NoError(t, err)
	attrs.Exportable = false
	_, err = generateKeyWithAttributes(ctx, b, backendName, attrs)
	require.NoError(t, err)
	stored, err := findKeyAttrs(ctx, b, "user-signing-key")
	require.NoError(t, err)
	signer, err := b.Signer(ctx, stored)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)

	_, err = svc.recordedDeviceSharePolicySigner(ctx, &devicereg.PolicyKey{Backend: backendName, KeyID: "user-signing-key", PublicKey: der})
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)
}

func TestDeviceSharePolicy_RecordedKeyGoneFailsClosed(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)
	pin := policyKeyOf(t, svc, ctx)

	b, _, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	require.NoError(t, err)
	attrs, err := findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	require.NoError(t, err)
	require.NoError(t, b.DeleteKey(ctx, attrs))

	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("b"))
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)
	assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx), "the policy is unchanged")
	assert.Equal(t, pin, policyKeyOf(t, svc, ctx), "the pin is unchanged")
	_, err = findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	assert.ErrorIs(t, err, ErrKeyNotFound, "no replacement key is created")

	// A different key planted under the name is not the recorded key.
	plantKey(t, svc, ctx, deviceSharePolicyKeyID)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("b"))
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)
	assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx))
}

// policyFailingSink takes every audit event but a policy write's.
type policyFailingSink struct {
	audittest.Recorder
}

func (f *policyFailingSink) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if ev.Action == auditActionSetDeviceSharePolicy {
		return errors.New("policy audit down")
	}
	return f.Recorder.Emit(ctx, ev)
}

// TestDeviceSharePolicy_AuditBeforeCommit holds that a write whose policy
// audit event fails, or that has no audit sink, publishes nothing.
func TestDeviceSharePolicy_AuditBeforeCommit(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)

	sink := &policyFailingSink{}
	svc.SetAuditLogger(sink)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("b"))
	require.Error(t, err)
	for _, ev := range sink.Events() {
		assert.NotEqual(t, auditActionSetDeviceSharePolicy, ev.Action)
	}
	assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx), "a failed policy audit leaves the old policy")

	svc.SetAuditLogger(nil)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("b"))
	assert.ErrorIs(t, err, errDeviceSharePolicyUnaudited)
	assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx), "an unaudited write is refused")
}

// TestDeviceSharePolicy_AuditCommitOnlyWhenWritten holds that a write whose
// store write fails leaves an attempt on the audit chain and no commit, and
// that a committed write records its commit tied to the statement served.
func TestDeviceSharePolicy_AuditCommitOnlyWhenWritten(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	rec := &audittest.Recorder{}
	svc.SetAuditLogger(rec)
	kv := &policyWriteFaultKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	reg, err := devicereg.NewRegistry(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc.SetDeviceRegistry(reg)

	kv.fail.Store(true)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.ErrorIs(t, err, errPolicyWriteFault)
	var attempts int
	for _, ev := range rec.Events() {
		if ev.Action != auditActionSetDeviceSharePolicy {
			continue
		}
		assert.Equal(t, deviceSharePolicyPhaseAttempt, ev.Details["phase"], "a write that never committed records no commit")
		attempts++
	}
	assert.Equal(t, 1, attempts)

	kv.fail.Store(false)
	got, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)
	ev := rec.LastEvent()
	require.NotNil(t, ev)
	assert.Equal(t, deviceSharePolicyPhaseCommit, ev.Details["phase"])
	assert.Equal(t, "1", ev.Details["serial"])
	digest := sha256.Sum256(got.Statement)
	assert.Equal(t, hex.EncodeToString(digest[:]), ev.Details["statement"], "the commit names the statement that won")
}

var errPolicyCommitSink = errors.New("device-share policy commit audit unavailable")

type policyCommitFaultSink struct {
	audittest.Recorder
	fail bool
}

func (f *policyCommitFaultSink) policyEvents() []*audit.Event {
	var events []*audit.Event
	for _, event := range f.Events() {
		if event.Action == auditActionSetDeviceSharePolicy {
			events = append(events, event)
		}
	}
	return events
}

func (f *policyCommitFaultSink) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if f.fail && ev.Action == auditActionSetDeviceSharePolicy && ev.Attributes["phase"] == deviceSharePolicyPhaseCommit {
		return errPolicyCommitSink
	}
	return f.Recorder.Emit(ctx, ev)
}

func TestDeviceSharePolicy_RetriesCommitAudit(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	factory := dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore())
	reg, err := devicereg.NewRegistry(factory)
	require.NoError(t, err)
	svc.SetDeviceRegistry(reg)
	sink := &policyCommitFaultSink{fail: true}
	svc.SetAuditLogger(sink)

	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("first"))
	require.ErrorIs(t, err, errPolicyCommitSink)
	first, err := svc.FetchDeviceSharePolicy(ctx)
	require.NoError(t, err)
	digest := sha256.Sum256(first.Statement)
	initial := sink.policyEvents()
	require.Len(t, initial, 1)
	assert.Equal(t, deviceSharePolicyPhaseAttempt, initial[0].Details["phase"])

	reopened, err := devicereg.NewRegistry(factory)
	require.NoError(t, err)
	svc.SetDeviceRegistry(reopened)
	retry := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "another-admin", TenantID: "tenant-1"})
	_, err = svc.SetDeviceSharePolicy(retry, setPolicyRequest("second"))
	assert.ErrorIs(t, err, errPolicyCommitSink)
	assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx))

	sink.fail = false
	_, err = svc.SetDeviceSharePolicy(retry, setPolicyRequest("second"))
	require.NoError(t, err)
	_, err = svc.SetDeviceSharePolicy(retry, setPolicyRequest("third"))
	require.NoError(t, err)

	events := sink.policyEvents()
	require.Len(t, events, 6)
	recovered := events[1]
	assert.Equal(t, deviceSharePolicyPhaseCommit, recovered.Details["phase"])
	assert.Equal(t, "1", recovered.Details["serial"])
	assert.Equal(t, "tenant-1", recovered.Details["target_tenant"])
	assert.Equal(t, hex.EncodeToString(digest[:]), recovered.Details["statement"])
	assert.Equal(t, "admin", recovered.Subject)
	assert.Equal(t, deviceSharePolicyPhaseAttempt, events[2].Details["phase"])
	assert.Equal(t, "2", events[2].Details["serial"])
	assert.Equal(t, uint64(3), currentPolicySerial(t, svc, ctx))
}

// policyWriteFaultKV is a memory KV store that refuses, on demand, every
// write of a policy statement.
type policyWriteFaultKV struct {
	*qrdbsdk.MemoryKVStore
	fail atomic.Bool
}

func (f *policyWriteFaultKV) refuse(value []byte) bool {
	return f.fail.Load() && bytes.Contains(value, []byte(`"statement"`))
}

var errPolicyWriteFault = errors.New("policy write down")

func (f *policyWriteFaultKV) Put(ctx context.Context, key string, value []byte) error {
	if f.refuse(value) {
		return errPolicyWriteFault
	}
	return f.MemoryKVStore.Put(ctx, key, value)
}

func (f *policyWriteFaultKV) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if f.refuse(value) {
		return false, errPolicyWriteFault
	}
	return f.MemoryKVStore.PutIfAbsent(ctx, key, value)
}

func (f *policyWriteFaultKV) PutIfAllAbsent(ctx context.Context, key string, value []byte, fences ...string) (bool, error) {
	if f.refuse(value) {
		return false, errPolicyWriteFault
	}
	return f.MemoryKVStore.PutIfAllAbsent(ctx, key, value, fences...)
}

func (f *policyWriteFaultKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	if f.refuse(next) {
		return false, errPolicyWriteFault
	}
	return f.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
}

// TestDeviceSharePolicy_FailedFirstWritePublishesNoKey holds that a first
// write whose registry write fails publishes neither a policy nor a key, and
// that the next write uses the key provisioned for the first.
func TestDeviceSharePolicy_FailedFirstWritePublishesNoKey(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	kv := &policyWriteFaultKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	reg, err := devicereg.NewRegistry(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc.SetDeviceRegistry(reg)

	kv.fail.Store(true)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.ErrorIs(t, err, errPolicyWriteFault)
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
	_, err = svc.DeviceSharePolicyKey(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound, "no key is published before a policy commits")

	kv.fail.Store(false)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)
	rec, err := reg.ProvisionedPolicyKey(ctx, "tenant-1")
	require.NoError(t, err)
	resp, err := svc.DeviceSharePolicyKey(ctx)
	require.NoError(t, err)
	assert.Equal(t, rec.PublicKey, resp.PublicKey, "the pin is the recorded key")
	assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx))
}

// TestDeviceSharePolicy_KeyQuota holds that provisioning the policy key
// takes a slot of the tenant's MaxKeys: a tenant at the limit cannot
// provision one, and a tenant at the limit with a key updates its policy.
func TestDeviceSharePolicy_KeyQuota(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	plantKey(t, svc, ctx, "quota-filler")
	q := &qrdbsdk.Quotas{MaxKeys: keyUsage(t, svc, "tenant-1")}
	require.Positive(t, q.MaxKeys)
	svc.SetTenantService(&fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "tenant-1", Name: "tenant-1", Quotas: q}})
	t.Cleanup(func() { svc.SetTenantService(nil) })

	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	requireKeyQuotaRefusal(t, err)
	_, err = svc.devices.load().ProvisionedPolicyKey(ctx, "tenant-1")
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyNotProvisioned)
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)

	q.MaxKeys++
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)
	require.Equal(t, q.MaxKeys, keyUsage(t, svc, "tenant-1"), "the tenant is at its limit")
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("b"))
	require.NoError(t, err, "an existing policy is updated at the limit")
	assert.Equal(t, uint64(2), currentPolicySerial(t, svc, ctx))
}

func TestDeviceSharePolicy_OperatorAlgorithmRefusal(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	e := &policyEnforcer{svc: svc, store: store, revisions: map[string]uint64{}}
	deny := []string{string(types.SigECDSAWithSHA256)}
	e.operator(t, cryptoagility.UseSignedDocument, deny)

	b, _, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	require.NoError(t, err)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("first"))
	assert.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	_, err = findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	assert.ErrorIs(t, err, ErrKeyNotFound)
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)

	e.operator(t, cryptoagility.UseSignedDocument, []string{string(types.SigEd25519)})
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("first"))
	require.NoError(t, err)

	e.operator(t, cryptoagility.UseSignedDocument, deny)
	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("second"))
	assert.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx))
}

// TestDeviceSharePolicy_RefusedWriteDeliversPendingCommit holds that a write
// refused for its algorithm, or for a policy key that is gone, still delivers
// the pending commit event of the write before it, as that writer's.
func TestDeviceSharePolicy_RefusedWriteDeliversPendingCommit(t *testing.T) {
	for name, tc := range map[string]struct {
		refuse  func(t *testing.T, svc *XKMSService, ctx context.Context)
		wantErr error
	}{
		"algorithm": {
			refuse: func(t *testing.T, svc *XKMSService, _ context.Context) {
				store, err := policystore.New(testutil.NewMemoryDAOFactory())
				require.NoError(t, err)
				svc.SetCryptoPolicyStore(store)
				e := &policyEnforcer{svc: svc, store: store, revisions: map[string]uint64{}}
				e.operator(t, cryptoagility.UseSignedDocument, []string{string(types.SigECDSAWithSHA256)})
			},
			wantErr: cryptoagility.ErrNoAllowedAlgorithm,
		},
		"key gone": {
			refuse: func(t *testing.T, svc *XKMSService, ctx context.Context) {
				b, _, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
				require.NoError(t, err)
				attrs, err := findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
				require.NoError(t, err)
				require.NoError(t, b.DeleteKey(ctx, attrs))
			},
			wantErr: devicereg.ErrPolicyKeyMismatch,
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, ctx := policyAuthzService(t, permDeviceShare)
			sink := &policyCommitFaultSink{fail: true}
			svc.SetAuditLogger(sink)
			_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("first"))
			require.ErrorIs(t, err, errPolicyCommitSink)
			require.Len(t, sink.policyEvents(), 1, "the attempt alone is audited")
			sink.fail = false

			tc.refuse(t, svc, ctx)
			other := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "another-admin", TenantID: "tenant-1"})
			_, err = svc.SetDeviceSharePolicy(other, setPolicyRequest("second"))
			assert.ErrorIs(t, err, tc.wantErr)

			events := sink.policyEvents()
			require.Len(t, events, 2, "the pending commit is delivered, the refused write is not attempted")
			assert.Equal(t, deviceSharePolicyPhaseCommit, events[1].Details["phase"])
			assert.Equal(t, "1", events[1].Details["serial"])
			assert.Equal(t, "admin", events[1].Subject)
			assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx))
		})
	}
}

// TestDeviceSharePolicy_BadKeyRecordDeliversPendingCommit holds that a write
// refused because the policy key's record is missing, the key itself still in
// the backend, or because the recorded public key is malformed, delivers the
// commit event the write before left pending, once, and changes nothing else.
func TestDeviceSharePolicy_BadKeyRecordDeliversPendingCommit(t *testing.T) {
	for name, spoil := range map[string]func(kv *qrdbsdk.MemoryKVStore, key string, value []byte) error{
		"record missing": func(kv *qrdbsdk.MemoryKVStore, key string, _ []byte) error {
			return kv.Delete(context.Background(), key)
		},
		"recorded public key malformed": func(kv *qrdbsdk.MemoryKVStore, key string, value []byte) error {
			var entity map[string]any
			dec := json.NewDecoder(bytes.NewReader(value))
			dec.UseNumber() // the entity's ID does not fit a float64
			if err := dec.Decode(&entity); err != nil {
				return err
			}
			record, ok := entity["record"].(map[string]any)
			if !ok {
				return errors.New("the stored entity holds no key record")
			}
			record["public_key"] = []byte{1}
			spoiled, err := json.Marshal(entity)
			if err != nil {
				return err
			}
			return kv.Put(context.Background(), key, spoiled)
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, ctx := policyAuthzService(t, permDeviceShare)
			kv := qrdbsdk.NewMemoryKVStore()
			reg, err := devicereg.NewRegistry(dao.NewStoreFactory(kv))
			require.NoError(t, err)
			svc.SetDeviceRegistry(reg)
			sink := &policyCommitFaultSink{fail: true}
			svc.SetAuditLogger(sink)
			_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("first"))
			require.ErrorIs(t, err, errPolicyCommitSink)
			require.Len(t, sink.policyEvents(), 1, "the attempt alone is audited")
			sink.fail = false
			first, err := svc.FetchDeviceSharePolicy(ctx)
			require.NoError(t, err)
			pin := policyKeyOf(t, svc, ctx)

			records := map[string][]byte{}
			require.NoError(t, kv.Scan(ctx, "", func(key string, value []byte) error {
				if bytes.Contains(value, []byte(`"record":{"backend"`)) {
					records[key] = bytes.Clone(value)
				}
				return nil
			}))
			require.Len(t, records, 1, "the tenant has one key record")
			for key, value := range records {
				require.NoError(t, spoil(kv, key, value))
			}
			spoiled, spoiledErr := reg.ProvisionedPolicyKey(ctx, "tenant-1")

			other := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "another-admin", TenantID: "tenant-1"})
			for range 2 {
				_, err = svc.SetDeviceSharePolicy(other, setPolicyRequest("second"))
				assert.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)
			}

			events := sink.policyEvents()
			require.Len(t, events, 2, "the pending commit is delivered once, no refused write is attempted")
			assert.Equal(t, deviceSharePolicyPhaseCommit, events[1].Details["phase"])
			assert.Equal(t, "1", events[1].Details["serial"])
			assert.Equal(t, "admin", events[1].Subject)
			current, err := svc.FetchDeviceSharePolicy(ctx)
			require.NoError(t, err)
			assert.Equal(t, first, current, "the stored policy is unchanged")
			assert.Equal(t, uint64(1), currentPolicySerial(t, svc, ctx))
			assert.Equal(t, pin, policyKeyOf(t, svc, ctx), "the pin is unchanged")
			record, recordErr := reg.ProvisionedPolicyKey(ctx, "tenant-1")
			assert.Equal(t, spoiled, record, "a refused write records no key")
			assert.Equal(t, spoiledErr, recordErr)
			b, _, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
			require.NoError(t, err)
			_, err = findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
			assert.NoError(t, err, "the backend key is left in place")
		})
	}
}
