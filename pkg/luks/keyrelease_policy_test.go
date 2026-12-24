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

package luks

import (
	"context"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

func krCryptoPolicy(uses ...cryptoagility.UsePolicy) *cryptoagility.Policy {
	return &cryptoagility.Policy{Uses: uses}
}

// krUnreadablePolicy is a policy that does not validate.
func krUnreadablePolicy() *cryptoagility.Policy {
	return krCryptoPolicy(cryptoagility.UsePolicy{Use: cryptoagility.UseLUKS2KDF, MinStrength: -1})
}

// krRetired allows only allowed for use and retires name until until.
func krRetired(use cryptoagility.Use, allowed, name cryptoagility.Name, until time.Time) *cryptoagility.Policy {
	return krCryptoPolicy(cryptoagility.UsePolicy{
		Use: use, Allowed: []cryptoagility.Name{allowed},
		Retired: []cryptoagility.Retirement{{Name: name, VerifyUntil: until}},
	})
}

func krAllow(use cryptoagility.Use, names ...cryptoagility.Name) *cryptoagility.Policy {
	return krCryptoPolicy(cryptoagility.UsePolicy{Use: use, Allowed: names})
}

func TestNegotiateCryptoPolicy(t *testing.T) {
	const cbc = "aes-cbc-essiv:sha256"
	strong := krCryptoPolicy(cryptoagility.UsePolicy{Use: cryptoagility.UseLUKS2Cipher, MinStrength: 192})
	tests := []struct {
		name    string
		params  VolumeParams
		policy  *cryptoagility.Policy
		cipher  string
		keySize int
		kdf     luks2.KDFType
		refused bool
	}{
		{name: "default size allowed", params: VolumeParams{KDF: krKDF()}, policy: krAllow(cryptoagility.UseLUKS2KeySize, "256", "512"), cipher: DefaultVolumeCipher, keySize: 512, kdf: luks2.KDFPBKDF2},
		{name: "default size replaced", params: VolumeParams{KDF: krKDF()}, policy: krAllow(cryptoagility.UseLUKS2KeySize, "256"), cipher: DefaultVolumeCipher, keySize: 256, kdf: luks2.KDFPBKDF2},
		{name: "default cipher replaced with a size it runs with", params: VolumeParams{KDF: krKDF()}, policy: krAllow(cryptoagility.UseLUKS2Cipher, cbc), cipher: cbc, keySize: 256, kdf: luks2.KDFPBKDF2},
		{name: "default KDF replaced", policy: krAllow(cryptoagility.UseLUKS2KDF, "pbkdf2"), cipher: DefaultVolumeCipher, kdf: luks2.KDFPBKDF2},
		{name: "strength rates the pair", params: VolumeParams{KDF: krKDF()}, policy: strong, cipher: DefaultVolumeCipher, keySize: 512, kdf: luks2.KDFPBKDF2},
		{name: "strength refuses the smaller XTS key", params: VolumeParams{Cipher: DefaultVolumeCipher, KeySize: 256, KDF: krKDF()}, policy: strong, refused: true},
		{name: "cipher refused", params: VolumeParams{Cipher: DefaultVolumeCipher, KDF: krKDF()}, policy: krAllow(cryptoagility.UseLUKS2Cipher, cbc), refused: true},
		{name: "key size refused", params: VolumeParams{KeySize: 512, KDF: krKDF()}, policy: krAllow(cryptoagility.UseLUKS2KeySize, "256"), refused: true},
		{name: "KDF refused", params: VolumeParams{KDF: krKDF()}, policy: krAllow(cryptoagility.UseLUKS2KDF, "argon2id"), refused: true},
		{name: "retired cipher refused for a new volume", params: VolumeParams{Cipher: DefaultVolumeCipher, KDF: krKDF()}, policy: krRetired(cryptoagility.UseLUKS2Cipher, cbc, DefaultVolumeCipher, time.Now().Add(time.Hour)), refused: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, policy := range []VolumePolicy{{OperatorPolicy: tt.policy}, {TenantPolicy: tt.policy}} {
				got, err := tt.params.Negotiate(policy)
				if tt.refused {
					require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
					require.ErrorIs(t, err, ErrAlgorithmNotAllowed)
					continue
				}
				require.NoError(t, err)
				assert.Equal(t, tt.cipher, got.Cipher)
				assert.Equal(t, tt.keySize, got.KeySize)
				assert.Equal(t, tt.kdf, got.KDF.Type)
			}
		})
	}
}

// Policies that leave no value both allow do not fall back to everything.
func TestNegotiateCryptoPolicyEmptyIntersection(t *testing.T) {
	_, err := VolumeParams{KDF: krKDF()}.Negotiate(VolumePolicy{
		OperatorPolicy: krAllow(cryptoagility.UseLUKS2KeySize, "512"),
		TenantPolicy:   krAllow(cryptoagility.UseLUKS2KeySize, "256"),
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}

func TestNegotiateWithoutCryptoPolicyUnchanged(t *testing.T) {
	want, err := VolumeParams{KDF: krKDF()}.Negotiate(VolumePolicy{})
	require.NoError(t, err)
	got, err := VolumeParams{KDF: krKDF()}.Negotiate(VolumePolicy{OperatorPolicy: krCryptoPolicy()})
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Equal(t, DefaultVolumeCipher, got.Cipher)
}

func TestFormatWithReleaseCryptoPolicy(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	p := krProvider(t, svc, node, "vol-key-1")

	for want, policy := range map[error]*cryptoagility.Policy{
		cryptoagility.ErrNoAllowedAlgorithm: krAllow(cryptoagility.UseLUKS2KDF, "argon2id"),
		cryptoagility.ErrInvalidPolicy:      krUnreadablePolicy(),
	} {
		_, err := FormatWithRelease(ctx, v, p, VolumeParams{KDF: krKDF()}, VolumePolicy{OperatorPolicy: policy})
		require.ErrorIs(t, err, want)
	}
	assert.Zero(t, svc.callCount(), "a refused format releases no key")
	_, err := v.Header(ctx)
	require.Error(t, err, "a refused format writes nothing")

	policy := krAllow(cryptoagility.UseLUKS2KeySize, "256")
	_, err = FormatWithRelease(ctx, v, p, VolumeParams{KDF: krKDF()}, VolumePolicy{TenantPolicy: policy})
	require.NoError(t, err)
	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient, nil, policy)
	require.NoError(t, err)
	key.Destroy()
}

func TestUnlockWithReleaseCryptoPolicy(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))
	release := svc.releaseFor(node.appraisal)
	later, earlier := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)

	retire := map[string]func(until time.Time) *cryptoagility.Policy{
		"cipher": func(until time.Time) *cryptoagility.Policy {
			return krRetired(cryptoagility.UseLUKS2Cipher, "aes-cbc-essiv:sha256", DefaultVolumeCipher, until)
		},
		"key size": func(until time.Time) *cryptoagility.Policy {
			return krRetired(cryptoagility.UseLUKS2KeySize, "256", "512", until)
		},
		"KDF": func(until time.Time) *cryptoagility.Policy {
			return krRetired(cryptoagility.UseLUKS2KDF, "argon2id", "pbkdf2", until)
		},
	}
	for name, policy := range retire {
		t.Run(name, func(t *testing.T) {
			key, err := UnlockWithRelease(ctx, v, release, node.recipient, policy(later))
			require.NoError(t, err, "a retired value opens the volume inside its grace period")
			key.Destroy()

			calls, uses := svc.callCount(), svc.uses("vol-key-1")
			_, err = UnlockWithRelease(ctx, v, release, node.recipient, nil, policy(earlier))
			require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
			assert.Equal(t, calls, svc.callCount(), "a refused volume calls no release")
			assert.Equal(t, uses, svc.uses("vol-key-1"))
		})
	}

	calls := svc.callCount()
	_, err := UnlockWithRelease(ctx, v, release, node.recipient, krAllow(cryptoagility.UseLUKS2KDF, "argon2id"))
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "outside the policy and never retired")
	_, err = UnlockWithRelease(ctx, v, release, node.recipient, krUnreadablePolicy())
	require.ErrorIs(t, err, cryptoagility.ErrInvalidPolicy)
	assert.Equal(t, calls, svc.callCount())

	key, err := UnlockWithRelease(ctx, v, release, node.recipient, krAllow(cryptoagility.UseLUKS2KeySize, "512"))
	require.NoError(t, err)
	key.Destroy()
}

func TestActivateWithReleaseCryptoPolicy(t *testing.T) {
	ctx := context.Background()
	old := checkKeyringAvailable
	checkKeyringAvailable = func(context.Context) error { return nil }
	t.Cleanup(func() { checkKeyringAvailable = old })
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))
	calls := svc.callCount()

	expired := krRetired(cryptoagility.UseLUKS2KDF, "argon2id", "pbkdf2", time.Now().Add(-time.Hour))
	_, err := ActivateWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient, "xkms-policy-test", expired)
	require.ErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
	assert.Equal(t, calls, svc.callCount())
}

func TestEnrollAndRotateCryptoPolicy(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	svc.addKey("vol-key-2")
	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))
	next := krProvider(t, svc, node, "vol-key-2")
	key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient)
	require.NoError(t, err)
	defer key.Destroy()
	calls := svc.callCount()

	// The KDF still opens the volume, but writes no new keyslot.
	inGrace := krRetired(cryptoagility.UseLUKS2KDF, "argon2id", "pbkdf2", time.Now().Add(time.Hour))
	for want, policy := range map[error]*cryptoagility.Policy{
		cryptoagility.ErrNoAllowedAlgorithm: inGrace,
		cryptoagility.ErrInvalidPolicy:      krUnreadablePolicy(),
	} {
		_, err = Enroll(ctx, v, key, next, krKDF(), policy)
		require.ErrorIs(t, err, want)
		_, err = RotateRelease(ctx, v, next, krKDF(), nil, policy)
		require.ErrorIs(t, err, want)
	}
	assert.Equal(t, calls, svc.callCount(), "a refused keyslot calls no release")

	_, err = RotateRelease(ctx, v, next, krKDF(), krAllow(cryptoagility.UseLUKS2KDF, "pbkdf2"))
	require.NoError(t, err)
}
