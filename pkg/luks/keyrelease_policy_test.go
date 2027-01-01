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
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"strconv"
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

// krDefault sets name as the default of use, within allowed.
func krDefault(use cryptoagility.Use, name cryptoagility.Name, allowed ...cryptoagility.Name) cryptoagility.UsePolicy {
	return cryptoagility.UsePolicy{Use: use, Default: name, Allowed: allowed}
}

// A parameter the caller leaves out takes the default a policy sets for its
// use, where the format takes it; one the caller gives is never replaced.
func TestNegotiateCryptoPolicyDefaults(t *testing.T) {
	const cbc = "aes-cbc-essiv:sha256"
	cipher, size, kdf := cryptoagility.UseLUKS2Cipher, cryptoagility.UseLUKS2KeySize, cryptoagility.UseLUKS2KDF
	given := VolumeParams{Cipher: DefaultVolumeCipher, KeySize: 512, KDF: krKDF()}
	tests := []struct {
		name             string
		params           VolumeParams
		operator, tenant *cryptoagility.Policy
		cipher           string
		keySize          int
	}{
		{name: "cipher, with a size it runs with", params: VolumeParams{KDF: krKDF()}, operator: krCryptoPolicy(krDefault(cipher, cbc)), cipher: cbc, keySize: 256},
		{name: "key size", params: VolumeParams{KDF: krKDF()}, operator: krCryptoPolicy(krDefault(size, "256")), cipher: DefaultVolumeCipher, keySize: 256},
		{name: "the tenant's before the operator's", params: VolumeParams{KDF: krKDF()}, operator: krCryptoPolicy(krDefault(size, "512")), tenant: krCryptoPolicy(krDefault(size, "256")), cipher: DefaultVolumeCipher, keySize: 256},
		{name: "the operator's where the tenant sets none", params: VolumeParams{KDF: krKDF()}, operator: krCryptoPolicy(krDefault(size, "256")), tenant: krAllow(size, "256", "512"), cipher: DefaultVolumeCipher, keySize: 256},
		{name: "a default outside the allowed set", params: VolumeParams{KDF: krKDF()}, operator: krCryptoPolicy(krDefault(size, "256", "512")), cipher: DefaultVolumeCipher, keySize: 512},
		{name: "a cipher the integrity mode does not take", params: VolumeParams{Integrity: IntegrityHMACSHA256, KDF: krKDF()}, operator: krCryptoPolicy(krDefault(cipher, cbc)), cipher: DefaultVolumeCipher, keySize: 512},
		{name: "a given cipher is kept", params: VolumeParams{Cipher: DefaultVolumeCipher, KDF: krKDF()}, operator: krCryptoPolicy(krDefault(cipher, cbc), krDefault(size, "256")), cipher: DefaultVolumeCipher, keySize: 256},
		{name: "given parameters are kept", params: given, operator: krCryptoPolicy(krDefault(cipher, cbc), krDefault(size, "256"), krDefault(kdf, "argon2id")), cipher: DefaultVolumeCipher, keySize: 512},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.params.Negotiate(VolumePolicy{OperatorPolicy: tt.operator, TenantPolicy: tt.tenant})
			require.NoError(t, err)
			assert.Equal(t, tt.cipher, got.Cipher)
			assert.Equal(t, tt.keySize, got.KeySize)
			assert.Equal(t, krKDF(), got.KDF)
		})
	}
}

// The header of a new volume, and the keyslot of a rotated credential, hold
// the defaults a policy sets for the parameters the caller leaves out.
func TestCryptoPolicyDefaultsReachTheHeader(t *testing.T) {
	if !runUnderFIPS140(t, "off") {
		return
	}
	const cbc = "aes-cbc-essiv:sha256"
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	svc.addKey("vol-key-2")
	node := newKRNode(t, true)
	v := krVolume(t)
	policy := krCryptoPolicy(
		krDefault(cryptoagility.UseLUKS2Cipher, cbc),
		krDefault(cryptoagility.UseLUKS2KeySize, "256"),
		krDefault(cryptoagility.UseLUKS2KDF, "pbkdf2"),
	)
	open := luks2.KDFParams{IterTime: time.Millisecond} // no KDF named, a short calibration
	enr, err := FormatWithRelease(ctx, v, krProvider(t, svc, node, "vol-key-1"), VolumeParams{KDF: open}, VolumePolicy{OperatorPolicy: policy})
	require.NoError(t, err)
	assert.Equal(t, luks2.KDFPBKDF2, krStoredKDF(t, v, enr.Keyslot.ID).Type, "format")
	h, err := v.Header(ctx)
	require.NoError(t, err)
	require.Len(t, h.Segments(), 1)
	assert.Equal(t, cbc, h.Segments()[0].Encryption)
	require.Len(t, h.Keyslots(), 1)
	assert.Equal(t, 32, h.Keyslots()[0].KeySize, "bytes of the volume key")

	enr, err = RotateRelease(ctx, v, krProvider(t, svc, node, "vol-key-2"), open, policy)
	require.NoError(t, err)
	assert.Equal(t, luks2.KDFPBKDF2, krStoredKDF(t, v, enr.Keyslot.ID).Type, "rotate")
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

// krStoredKDF returns the KDF v's header stores for the keyslot id.
func krStoredKDF(t *testing.T, v *luks2.Volume, id int) luks2.KDFParams {
	t.Helper()
	h, err := v.Header(context.Background())
	require.NoError(t, err)
	for _, slot := range h.Keyslots() {
		if slot.ID == id {
			return slot.KDF
		}
	}
	require.Failf(t, "no keyslot", "id %d", id)
	return luks2.KDFParams{}
}

// A policy that permits the default KDF leaves it to go-luks2, so a new
// keyslot stores the same PBKDF2 hash with the policy as without one.
func TestCryptoPolicyKeepsDefaultKDFInFIPSMode(t *testing.T) {
	if !runUnderFIPS140(t, "on") {
		return
	}
	ctx := context.Background()
	open := luks2.KDFParams{IterTime: time.Millisecond} // no KDF named, a short calibration
	hashes := func(policy *cryptoagility.Policy) (format, enroll, rotate crypto.Hash) {
		svc := newKRService(t)
		for _, id := range []string{"vol-key-1", "vol-key-2", "vol-key-3"} {
			svc.addKey(id)
		}
		node := newKRNode(t, true)
		v := krVolume(t)
		enr, err := FormatWithRelease(ctx, v, krProvider(t, svc, node, "vol-key-1"), VolumeParams{KDF: open}, VolumePolicy{TenantPolicy: policy})
		require.NoError(t, err)
		format = krStoredKDF(t, v, enr.Keyslot.ID).Hash

		key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient, policy)
		require.NoError(t, err)
		defer key.Destroy()
		enr, err = Enroll(ctx, v, key, krProvider(t, svc, node, "vol-key-2"), open, policy)
		require.NoError(t, err)
		enroll = krStoredKDF(t, v, enr.Keyslot.ID).Hash

		enr, err = RotateRelease(ctx, v, krProvider(t, svc, node, "vol-key-3"), open, policy)
		require.NoError(t, err)
		rotate = krStoredKDF(t, v, enr.Keyslot.ID).Hash
		return format, enroll, rotate
	}
	format, enroll, rotate := hashes(nil)
	assert.Equal(t, crypto.SHA512, enroll)
	assert.Equal(t, crypto.SHA512, rotate)
	gotFormat, gotEnroll, gotRotate := hashes(krAllow(cryptoagility.UseLUKS2KDF, "argon2id", "pbkdf2"))
	assert.Equal(t, format, gotFormat, "format")
	assert.Equal(t, enroll, gotEnroll, "enroll")
	assert.Equal(t, rotate, gotRotate, "rotate")
}

// An Argon2 cost with no KDF named asks for argon2id: a policy judges it as
// that, and the cost is either kept or refused.
func TestNegotiateCryptoPolicyArgon2Cost(t *testing.T) {
	if !runUnderFIPS140(t, "off") {
		return
	}
	for name, cost := range map[string]luks2.KDFParams{
		"all":      {Time: 4, MemoryKiB: 65536, Parallel: 1},
		"time":     {Time: 4},
		"memory":   {MemoryKiB: 65536},
		"parallel": {Parallel: 1},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VolumeParams{KDF: cost}.Negotiate(VolumePolicy{OperatorPolicy: krAllow(cryptoagility.UseLUKS2KDF, "pbkdf2")})
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			require.ErrorIs(t, err, ErrAlgorithmNotAllowed)

			got, err := VolumeParams{KDF: cost}.Negotiate(VolumePolicy{OperatorPolicy: krAllow(cryptoagility.UseLUKS2KDF, "argon2id")})
			require.NoError(t, err)
			want := cost
			want.Type = luks2.KDFArgon2id
			assert.Equal(t, want, got.KDF)
		})
	}
}

// In FIPS mode a keyslot whose KDF the mode does not approve is refused
// before any release is asked for.
func TestCryptoPolicyUnapprovedKDFCallsNoReleaseInFIPSMode(t *testing.T) {
	if !runUnderFIPS140(t, "on") {
		return
	}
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

	// The stored PBKDF2 keyslot still opens the volume, so only the new
	// keyslot's KDF is refused.
	policy := krRetired(cryptoagility.UseLUKS2KDF, "argon2id", "pbkdf2", time.Now().Add(time.Hour))
	for name, kdf := range map[string]luks2.KDFParams{
		"default":     {},
		"named":       {Type: luks2.KDFArgon2id},
		"Argon2 cost": {Time: 4, MemoryKiB: 65536, Parallel: 1},
	} {
		_, err = RotateRelease(ctx, v, next, kdf, policy)
		require.ErrorIs(t, err, luks2.ErrFIPSNotApproved, name)
		_, err = Enroll(ctx, v, key, next, kdf, policy)
		require.ErrorIs(t, err, luks2.ErrFIPSNotApproved, name)
		_, err = VolumeParams{KDF: kdf}.Negotiate(VolumePolicy{OperatorPolicy: policy})
		require.ErrorIs(t, err, luks2.ErrFIPSNotApproved, name)
		assert.Equal(t, calls, svc.callCount(), "%s: a refused keyslot calls no release", name)
	}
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

// krEditHeader rewrites the JSON metadata of both header copies of the
// LUKS2 container image with edit, each under a valid checksum.
func krEditHeader(t *testing.T, image []byte, edit func(metadata map[string]any)) []byte {
	t.Helper()
	const (
		binaryHeader   = 4096
		sizeOffset     = 8
		checksumOffset = 0x1c0
		checksumArea   = 64
	)
	out := bytes.Clone(image)
	size := int(binary.BigEndian.Uint64(out[sizeOffset:]))
	for _, start := range []int{0, size} {
		header := out[start : start+size]
		area := header[binaryHeader:]
		var metadata map[string]any
		require.NoError(t, json.Unmarshal(bytes.TrimRight(area, "\x00"), &metadata))
		edit(metadata)
		raw, err := json.Marshal(metadata)
		require.NoError(t, err)
		require.Less(t, len(raw), len(area))
		clear(area)
		copy(area, raw)
		checksum := header[checksumOffset : checksumOffset+checksumArea]
		clear(checksum)
		sum := sha256.Sum256(header)
		copy(checksum, sum[:])
	}
	return out
}

// krMembers returns the JSON objects under the named member of metadata.
func krMembers(t *testing.T, metadata map[string]any, member string) []map[string]any {
	t.Helper()
	objects, ok := metadata[member].(map[string]any)
	require.True(t, ok, member)
	require.NotEmpty(t, objects, member)
	var out []map[string]any
	for _, o := range objects {
		object, ok := o.(map[string]any)
		require.True(t, ok, member)
		out = append(out, object)
	}
	return out
}

// A header value that is no name of its use never opens a volume whose
// policy limits the use, and no release is called for it.
func TestUnlockWithReleaseCryptoPolicyUnknownHeaderValue(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))
	image, err := os.ReadFile(v.Path())
	require.NoError(t, err)
	headers := image[:2*binary.BigEndian.Uint64(image[8:])]
	calls := svc.callCount()

	set := func(member, name string, value any) func(*testing.T, map[string]any) {
		return func(t *testing.T, metadata map[string]any) {
			for _, object := range krMembers(t, metadata, member) {
				object[name] = value
			}
		}
	}
	cipher := krAllow(cryptoagility.UseLUKS2Cipher, DefaultVolumeCipher)
	keySize := krAllow(cryptoagility.UseLUKS2KeySize, "512")
	kdf := krAllow(cryptoagility.UseLUKS2KDF, "pbkdf2")
	integrity := krAllow(cryptoagility.UseLUKS2Integrity, IntegrityNone)
	tests := []struct {
		name   string
		edit   func(*testing.T, map[string]any)
		policy *cryptoagility.Policy
		want   error
	}{
		{"cipher", set("segments", "encryption", "serpent-xts-plain64"), cipher, cryptoagility.ErrNoAllowedAlgorithm},
		{"empty cipher", set("segments", "encryption", ""), cipher, luks2.ErrInvalidHeader},
		{"no data segment", func(_ *testing.T, m map[string]any) {
			m["segments"] = map[string]any{}
			for _, digest := range krMembers(t, m, "digests") {
				digest["segments"] = []any{}
			}
		}, cipher, luks2.ErrInvalidHeader},
		{"key size", set("keyslots", "key_size", 48), keySize, cryptoagility.ErrNoAllowedAlgorithm},
		{"KDF", func(t *testing.T, m map[string]any) {
			for _, slot := range krMembers(t, m, "keyslots") {
				slot["kdf"].(map[string]any)["type"] = "scrypt"
			}
		}, kdf, cryptoagility.ErrNoAllowedAlgorithm},
		{"token integrity", set("tokens", "integrity", "hmac-sha256"), integrity, ErrInvalidReleaseToken},
		{"segment integrity", set("segments", "integrity", map[string]any{
			"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none",
		}), integrity, cryptoagility.ErrNoAllowedAlgorithm},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			edited := krEditHeader(t, headers, func(m map[string]any) { tt.edit(t, m) })
			f, err := os.OpenFile(v.Path(), os.O_WRONLY, 0)
			require.NoError(t, err)
			_, err = f.WriteAt(edited, 0)
			require.NoError(t, err)
			require.NoError(t, f.Close())

			key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient, tt.policy)
			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, key)
			assert.Equal(t, calls, svc.callCount(), "a refused volume calls no release")
		})
	}
}

// A token that names a keyslot the volume does not have is refused with a
// policy as it is without one, a live keyslot beside it or not.
func TestUnlockWithReleaseCryptoPolicyMissingKeyslot(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)
	enr := krFormatVolume(t, v, krProvider(t, svc, node, "vol-key-1"))
	image, err := os.ReadFile(v.Path())
	require.NoError(t, err)
	headers := image[:2*binary.BigEndian.Uint64(image[8:])]
	live, missing := strconv.Itoa(enr.Keyslot.ID), strconv.Itoa(enr.Keyslot.ID+5)

	for name, keyslots := range map[string][]any{
		"live first":    {live, missing},
		"missing first": {missing, live},
		"missing only":  {missing},
	} {
		t.Run(name, func(t *testing.T) {
			edited := krEditHeader(t, headers, func(m map[string]any) {
				for _, token := range krMembers(t, m, "tokens") {
					token["keyslots"] = keyslots
				}
			})
			f, err := os.OpenFile(v.Path(), os.O_WRONLY, 0)
			require.NoError(t, err)
			_, err = f.WriteAt(edited, 0)
			require.NoError(t, err)
			require.NoError(t, f.Close())

			for _, policy := range []*cryptoagility.Policy{nil, krAllow(cryptoagility.UseLUKS2KDF, "pbkdf2")} {
				key, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient, policy)
				require.ErrorIs(t, err, luks2.ErrKeyslotNotFound)
				assert.Nil(t, key)
			}
		})
	}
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
