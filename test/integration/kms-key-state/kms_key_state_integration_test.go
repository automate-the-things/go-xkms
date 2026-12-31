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

//go:build integration

// Package kmskeystate is the integration suite of the kms-key-state SPEC
// row (make integration-test-kms-key-state): it drives a real XKMSService
// with a software backend and a persisted key-policy store through the
// embedded transport client, and proves the row end to end: enabled,
// disabled, revoked and pending-deletion state; DeleteKey scheduling with the
// default 30-day window and the 7-day minimum; cancel; the host-ticked purge;
// and Sign, Encrypt, Decrypt, wrap and unwrap refusing a key that is not
// enabled with the typed keypolicy.KeyUnavailableError.
package kmskeystate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const backendName = "software"

// systemCtx carries the system tenant's operator: the service refuses a
// request with no identity.
func systemCtx() context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "so@example.com", TenantID: qrdbsdk.SystemTenantID,
	})
}

// fixture is a real service, the embedded client that drives it, and the
// ciphertext and wrapped key the refusal checks replay.
type fixture struct {
	svc     *xkms.XKMSService
	client  *embedded.Transport
	sealed  *transport.EncryptResponse
	wrapped *transport.WrapKeyByIDResponse
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	factory, ok := xkms.GetBackendFactory(xkms.BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{})
	require.NoError(t, err)
	b, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{backendName: b},
		DefaultBackend: backendName,
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	policies, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(policies)
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyVersionStore(versions)
	svc.SetKeyUseAuditLogger(&audittest.Recorder{})

	client, err := embedded.New(svc)
	require.NoError(t, err)
	f := &fixture{svc: svc, client: client}

	ctx := systemCtx()
	f.generate(t, "signer", "signing", "ecdsa")
	f.generate(t, "aead", "encryption", "aes-256-gcm")
	f.generate(t, "kek", "encryption", "aes-256-gcm")
	f.generate(t, "target", "encryption", "aes-256-gcm")

	f.sealed, err = client.Encrypt(ctx, &transport.EncryptRequest{Backend: backendName, KeyID: "aead", Plaintext: []byte("payload")})
	require.NoError(t, err)
	f.wrapped, err = f.wrap(ctx)
	require.NoError(t, err)
	return f
}

func (f *fixture) generate(t *testing.T, keyID, keyType, algorithm string) {
	t.Helper()
	_, err := f.client.GenerateKey(systemCtx(), &transport.GenerateKeyRequest{
		Backend: backendName, KeyID: keyID, KeyType: keyType, Algorithm: algorithm, Exportable: true,
	})
	require.NoError(t, err, "generate %s", keyID)
}

func (f *fixture) wrap(ctx context.Context) (*transport.WrapKeyByIDResponse, error) {
	return f.client.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", WrappingKeyBackend: backendName,
		TargetKeyID: "target", TargetKeyBackend: backendName,
		Algorithm: string(types.WrapAESKW),
	})
}

// privateUses returns, per operation the row names, the call and the key
// whose state gates it.
func (f *fixture) privateUses(ctx context.Context) map[string]struct {
	keyID string
	call  func() error
} {
	unwrapped := 0
	return map[string]struct {
		keyID string
		call  func() error
	}{
		"sign": {"signer", func() error {
			_, err := f.client.Sign(ctx, &transport.SignRequest{Backend: backendName, KeyID: "signer", Data: []byte("payload")})
			return err
		}},
		"encrypt": {"aead", func() error {
			_, err := f.client.Encrypt(ctx, &transport.EncryptRequest{Backend: backendName, KeyID: "aead", Plaintext: []byte("payload")})
			return err
		}},
		"decrypt": {"aead", func() error {
			_, err := f.client.Decrypt(ctx, &transport.DecryptRequest{
				Backend: backendName, KeyID: "aead", Ciphertext: f.sealed.Ciphertext,
				Nonce: f.sealed.Nonce, Tag: f.sealed.Tag, GCMNonceMode: f.sealed.GCMNonceMode,
			})
			return err
		}},
		"wrap": {"kek", func() error {
			_, err := f.wrap(ctx)
			return err
		}},
		"unwrap": {"kek", func() error {
			unwrapped++
			_, err := f.client.UnwrapKeyByID(ctx, &transport.UnwrapKeyByIDRequest{
				WrappedKey: f.wrapped.WrappedKey, UnwrappingKeyID: "kek", UnwrappingKeyBackend: backendName,
				Algorithm:   string(types.WrapAESKW),
				TargetKeyID: "unwrapped-" + string(rune('a'+unwrapped)), TargetKeyBackend: backendName,
				TargetKeyType: "aes", TargetKeySize: 256,
			})
			return err
		}},
	}
}

// requireRefused asserts every private use of a key in want state is refused
// with the typed KeyUnavailableError naming that state.
func requireRefused(t *testing.T, f *fixture, want keypolicy.Status) {
	t.Helper()
	for name, use := range f.privateUses(systemCtx()) {
		var unavailable *keypolicy.KeyUnavailableError
		err := use.call()
		require.ErrorAs(t, err, &unavailable, "%s on a %s key: err = %v", name, want, err)
		assert.Equal(t, want, unavailable.Status, name)
		assert.Equal(t, use.keyID, unavailable.KeyID, name)
	}
}

func requireAllowed(t *testing.T, f *fixture) {
	t.Helper()
	for name, use := range f.privateUses(systemCtx()) {
		require.NoError(t, use.call(), "%s on an enabled key", name)
	}
}

func setStatus(t *testing.T, f *fixture, status transport.KeyStatus) {
	t.Helper()
	for _, keyID := range []string{"signer", "aead", "kek"} {
		_, err := f.client.UpdateKeyStatus(systemCtx(), &transport.UpdateKeyStatusRequest{
			Backend: backendName, KeyID: keyID, Status: status,
		})
		require.NoError(t, err, "%s -> %s", keyID, status)
	}
}

func metadata(t *testing.T, f *fixture, keyID string) *transport.KeyMetadata {
	t.Helper()
	resp, err := f.client.GetKeyMetadata(systemCtx(), &transport.KeyManagementRequest{Backend: backendName, KeyID: keyID})
	require.NoError(t, err)
	require.NotNil(t, resp.Metadata)
	return resp.Metadata
}

func TestKMSKeyState_EnabledKeyServesEveryUse(t *testing.T) {
	f := newFixture(t)
	assert.Equal(t, transport.KeyStatusEnabled, metadata(t, f, "signer").Status)
	requireAllowed(t, f)
}

func TestKMSKeyState_DisabledKeyRefusedThenReEnabled(t *testing.T) {
	f := newFixture(t)
	setStatus(t, f, transport.KeyStatusDisabled)
	assert.Equal(t, transport.KeyStatusDisabled, metadata(t, f, "aead").Status)
	requireRefused(t, f, keypolicy.StatusDisabled)

	setStatus(t, f, transport.KeyStatusEnabled)
	requireAllowed(t, f)
}

func TestKMSKeyState_RevokedKeyRefused(t *testing.T) {
	f := newFixture(t)
	for _, keyID := range []string{"signer", "aead", "kek"} {
		_, err := f.client.RevokeKey(systemCtx(), &transport.RevokeKeyRequest{Backend: backendName, KeyID: keyID, Reason: "compromised"})
		require.NoError(t, err)
	}
	requireRefused(t, f, keypolicy.StatusRevoked)
}

func TestKMSKeyState_DeleteSchedulesTheDefaultWindow(t *testing.T) {
	f := newFixture(t)
	ctx := systemCtx()

	deletedAt := time.Now()
	for _, keyID := range []string{"signer", "aead", "kek"} {
		_, err := f.client.DeleteKey(ctx, backendName, keyID)
		require.NoError(t, err)
	}

	// The key stays: DeleteKey scheduled it instead of deleting it.
	_, err := f.client.GetKey(ctx, backendName, "signer")
	require.NoError(t, err, "a key pending deletion stays until purge")
	meta := metadata(t, f, "signer")
	assert.Equal(t, transport.KeyStatusPendingDeletion, meta.Status)
	window := keypolicy.DefaultDeletionWindow
	assert.Equal(t, 30*24*time.Hour, window)
	assert.GreaterOrEqual(t, meta.DeletionDate, deletedAt.Add(window).Add(-time.Minute).Unix())
	assert.LessOrEqual(t, meta.DeletionDate, time.Now().Add(window).Add(time.Minute).Unix())

	requireRefused(t, f, keypolicy.StatusPendingDeletion)

	_, err = f.client.DeleteKey(ctx, backendName, "signer")
	assert.Error(t, err, "a second delete of a key pending deletion is refused")
}

func TestKMSKeyState_WindowUnderTheMinimumRefused(t *testing.T) {
	f := newFixture(t)
	assert.Equal(t, 7*24*time.Hour, keypolicy.MinDeletionWindow)

	short := int64((keypolicy.MinDeletionWindow - time.Second) / time.Second)
	_, err := f.client.ScheduleKeyDeletion(systemCtx(), &transport.ScheduleKeyDeletionRequest{
		Backend: backendName, KeyID: "signer", WindowSeconds: short,
	})
	require.True(t, errors.Is(err, keypolicy.ErrDeletionWindowTooShort), "err = %v", err)
	assert.Equal(t, transport.KeyStatusEnabled, metadata(t, f, "signer").Status, "a refused schedule leaves the key enabled")
}

func TestKMSKeyState_CancelRestoresTheKey(t *testing.T) {
	f := newFixture(t)
	ctx := systemCtx()
	for _, keyID := range []string{"signer", "aead", "kek"} {
		_, err := f.client.DeleteKey(ctx, backendName, keyID)
		require.NoError(t, err)
	}
	for _, keyID := range []string{"signer", "aead", "kek"} {
		resp, err := f.client.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{Backend: backendName, KeyID: keyID})
		require.NoError(t, err)
		assert.Equal(t, transport.KeyStatusEnabled, resp.Status, keyID)
		assert.Zero(t, resp.DeletionDate, keyID)
	}
	requireAllowed(t, f)

	_, err := f.client.CancelKeyDeletion(ctx, &transport.KeyManagementRequest{Backend: backendName, KeyID: "signer"})
	assert.True(t, errors.Is(err, keypolicy.ErrNotPendingDeletion), "cancel of a key not pending deletion: err = %v", err)

	purged, err := f.svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Hour))
	require.NoError(t, err)
	assert.Empty(t, purged, "a cancelled key is never purged")
}

func TestKMSKeyState_HostTickPurgesAfterTheWindow(t *testing.T) {
	f := newFixture(t)
	ctx := systemCtx()

	minimum := int64(keypolicy.MinDeletionWindow / time.Second)
	scheduled, err := f.client.ScheduleKeyDeletion(ctx, &transport.ScheduleKeyDeletionRequest{
		Backend: backendName, KeyID: "signer", WindowSeconds: minimum,
	})
	require.NoError(t, err)
	assert.Equal(t, transport.KeyStatusPendingDeletion, scheduled.Status)

	purged, err := f.svc.PurgeDueKeys(ctx, "", time.Now())
	require.NoError(t, err)
	assert.Empty(t, purged, "nothing is purged inside the window")
	_, err = f.client.GetKey(ctx, backendName, "signer")
	require.NoError(t, err)

	purged, err = f.svc.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.MinDeletionWindow+time.Minute))
	require.NoError(t, err)
	assert.Equal(t, []string{"signer"}, purged)
	_, err = f.client.GetKey(ctx, backendName, "signer")
	assert.Error(t, err, "a purged key is gone")
	_, err = f.client.GetKey(ctx, backendName, "aead")
	assert.NoError(t, err, "a key not pending deletion is kept")
}
