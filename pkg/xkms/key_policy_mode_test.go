package xkms

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// modeBlindBackend stands in for a backend such as Vault Transit, whose
// symmetric encrypter ignores EncryptOptions.Mode and always runs the key's
// authenticated encryption.
type modeBlindBackend struct {
	Backend
	provider *modeBlindProvider
}

func (b *modeBlindBackend) KeyProvider() types.KeyProvider { return b.provider }

type modeBlindProvider struct {
	types.SymmetricKeyProvider
	encrypts atomic.Int64
}

func (p *modeBlindProvider) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	enc, err := p.SymmetricKeyProvider.SymmetricEncrypter(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return &modeBlindEncrypter{inner: enc, encrypts: &p.encrypts}, nil
}

type modeBlindEncrypter struct {
	inner    types.SymmetricEncrypter
	encrypts *atomic.Int64
}

func (e *modeBlindEncrypter) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	e.encrypts.Add(1)
	o := types.EncryptOptions{}
	if opts != nil {
		o = *opts
	}
	o.Mode, o.IV = "", nil
	return e.inner.Encrypt(plaintext, &o)
}

func (e *modeBlindEncrypter) Decrypt(data *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	return e.inner.Decrypt(data, opts)
}

// installModeBlind replaces the "software" backend with one whose encrypter
// ignores the requested cipher mode.
func installModeBlind(t *testing.T, svc *XKMSService) *modeBlindProvider {
	t.Helper()
	b := svc.backends["software"]
	sym, ok := b.KeyProvider().(types.SymmetricKeyProvider)
	require.True(t, ok)
	p := &modeBlindProvider{SymmetricKeyProvider: sym}
	svc.backends["software"] = &modeBlindBackend{Backend: b, provider: p}
	return p
}

// A backend that ignores the requested mode runs authenticated encryption
// anyway, so a mode it cannot honour is refused before admission: it is never
// an unmetered way past an exhausted AEAD limit.
func TestEncrypt_ModeTheBackendIgnoresIsMeteredAsAEAD(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	p := installModeBlind(t, svc)

	// No new provider contract: a mode is passed on, never refused, and the
	// encryption is metered as the AEAD invocation it may be.
	_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	require.NoError(t, err)
	require.Equal(t, int64(1), p.encrypts.Load())
	got, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	require.Equal(t, uint64(1), got.Metadata.UsageStats.SafetyOperations)
	require.Equal(t, uint64(32), got.Metadata.UsageStats.Bytes)

	// So the safety limit bounds it.
	_, err = svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 1})
	require.NoError(t, err)
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("secret")})
	require.NoError(t, err)
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: make([]byte, 32), Mode: "cbc"})
	require.Error(t, err)
	require.Equal(t, int64(2), p.encrypts.Load(), "the backend must not run an encryption the limit forbids")
}
