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
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// TestDeviceSharePolicy_UnrecordedKeyIsAdopted holds that a key already
// under the reserved policy key name, which no record names (an earlier
// attempt created it and stopped before recording it), is adopted by the
// next write: it becomes the recorded key and the pin, and no second key is
// created. No caller can create a key under the reserved name.
func TestDeviceSharePolicy_UnrecordedKeyIsAdopted(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	b, planted := plantKey(t, svc, ctx, deviceSharePolicyKeyID)
	signer, err := b.Signer(ctx, planted)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)

	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err)
	assert.Equal(t, signer.Public(), policyKeyOf(t, svc, ctx), "the unrecorded key is the pin")
	rec, err := svc.devices.load().ProvisionedPolicyKey(ctx, "tenant-1")
	require.NoError(t, err)
	assert.Equal(t, der, rec.PublicKey)
}

// readBackFailingBackend fails the first Signer call after a key is
// generated, as an interrupted first write does, and keeps the public key
// of every key it generates.
type readBackFailingBackend struct {
	Backend
	generated []crypto.PublicKey
	failed    bool
}

func (b *readBackFailingBackend) GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	k, err := b.Backend.GenerateEd25519(ctx, attrs)
	if err == nil {
		if s, ok := k.(crypto.Signer); ok {
			b.generated = append(b.generated, s.Public())
		}
	}
	return k, err
}

func (b *readBackFailingBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if len(b.generated) > 0 && !b.failed {
		b.failed = true
		return nil, errors.New("read-back interrupted")
	}
	return b.Backend.Signer(ctx, attrs)
}

// TestDeviceSharePolicy_InterruptedFirstWriteRetries holds that a first
// write interrupted after the key was created (read-back failed) does not
// block later writes: the retry succeeds with the same key, and no second
// key is generated.
func TestDeviceSharePolicy_InterruptedFirstWriteRetries(t *testing.T) {
	fb := &readBackFailingBackend{}
	svc, ctx := policyServiceOver(t, func(b Backend) Backend { fb.Backend = b; return fb })

	_, err := svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.Error(t, err, "the read-back failure fails the first write")
	require.Len(t, fb.generated, 1)

	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	require.NoError(t, err, "the retry is not blocked by the unrecorded key")
	require.Len(t, fb.generated, 1, "the retry creates no second key")
	assert.Equal(t, fb.generated[0], policyKeyOf(t, svc, ctx), "the retry signs with the key the first attempt created")
}

// TestDeviceSharePolicy_AnotherNodesClaimCreatesNoKey holds that while
// another node holds the tenant's provisioning claim, a write here is
// refused with ErrPolicyConflict and creates no key, so a backend that keeps
// two objects under one label (PKCS#11) never gets a second policy key.
func TestDeviceSharePolicy_AnotherNodesClaimCreatesNoKey(t *testing.T) {
	svc, ctx := policyAuthzService(t, permDeviceShare)
	b, backendName, err := svc.resolveTenantBackendWithName("", scopedTenantIDFromContext(ctx))
	require.NoError(t, err)
	_, err = svc.devices.load().ClaimPolicyKey(ctx, devicepolicykey.ProvisioningGrant(), "tenant-1", backendName, deviceSharePolicyKeyID)
	require.NoError(t, err)

	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	assert.ErrorIs(t, err, devicereg.ErrPolicyConflict)
	_, err = findKeyAttrs(ctx, b, deviceSharePolicyKeyID)
	assert.ErrorIs(t, err, ErrKeyNotFound, "no key is created under another node's claim")
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
}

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
	require.NoError(t, svc.devices.load().RecordPolicyKey(ctx, devicepolicykey.ProvisioningGrant(), "tenant-1", "",
		&devicereg.PolicyKey{Backend: backendName, KeyID: deviceSharePolicyKeyID, PublicKey: der}))

	_, err = svc.SetDeviceSharePolicy(ctx, setPolicyRequest("a"))
	assert.ErrorIs(t, err, devicereg.ErrPolicyKeyMismatch)
	_, err = svc.FetchDeviceSharePolicy(ctx)
	assert.ErrorIs(t, err, devicereg.ErrPolicyNotFound)
}

// TestDeviceSharePolicy_RecordedKeyGoneFailsClosed holds that a write after
// the recorded key is gone fails, creates no other key, and leaves the
// policy and its pin unchanged.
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
