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
	"crypto/fips140"
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

const (
	kriCBC = "aes-cbc-essiv:sha256"
	kriGCM = "aes-gcm-random"
)

// kriModes are the integrity modes go-luks2 offers in the running mode.
func kriModes() []string {
	modes := []string{IntegrityHMACSHA256, IntegrityHMACSHA512}
	if !fips140.Enabled() {
		modes = append(modes, IntegrityAEAD)
	}
	return modes
}

// kriVolume returns a volume of integrity mode mode with a keyslot and token
// for p. go-luks2 writes the header, then the tags of the data area through
// device-mapper, which needs a block device and root: on this regular file
// the second step fails and the header is complete. A volume that maps is
// the integration suite's.
func kriVolume(t *testing.T, p *ReleaseProvider, mode string) *luks2.Volume {
	t.Helper()
	ctx := context.Background()
	v := krVolume(t)
	params, err := VolumeParams{KDF: krKDF(), Integrity: mode}.Negotiate(VolumePolicy{})
	require.NoError(t, err)
	if mode == IntegrityNone {
		_, err = FormatWithRelease(ctx, v, p, params, VolumePolicy{})
		require.NoError(t, err)
		return v
	}
	boot, err := bootstrapCredential()
	require.NoError(t, err)
	defer func() { _ = boot.Destroy() }()
	require.Error(t, v.Format(ctx, boot, params.formatParams()), "a regular file has no data area to authenticate")
	key, err := v.Unlock(ctx, boot)
	require.NoError(t, err)
	defer key.Destroy()
	_, err = Enroll(ctx, v, key, p, krKDF())
	require.NoError(t, err)
	require.NoError(t, v.RemoveKeyslot(ctx, key.Keyslot()))
	return v
}

// kriHeaders returns the two header areas of v.
func kriHeaders(t *testing.T, v *luks2.Volume) []byte {
	t.Helper()
	image, err := os.ReadFile(v.Path())
	require.NoError(t, err)
	return image[:2*binary.BigEndian.Uint64(image[8:])]
}

func kriWriteHeaders(t *testing.T, v *luks2.Volume, headers []byte) {
	t.Helper()
	f, err := os.OpenFile(v.Path(), os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteAt(headers, 0)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

// kriTokenModes returns the integrity mode of each key-release token of v,
// and kriHeaderMode the one of its data segment.
func kriTokenModes(t *testing.T, v *luks2.Volume) []string {
	t.Helper()
	_, tokens, err := releaseTokens(context.Background(), v)
	require.NoError(t, err)
	var out []string
	for _, rt := range tokens {
		var mode string
		require.NoError(t, json.Unmarshal(rt.token.Members["integrity"], &mode))
		out = append(out, mode)
	}
	return out
}

func kriHeaderMode(t *testing.T, v *luks2.Volume) string {
	t.Helper()
	h, err := v.Header(context.Background())
	require.NoError(t, err)
	stored, err := readHeaderValues(h)
	require.NoError(t, err)
	require.Len(t, h.Segments(), 1)
	return stored.integrity[h.Segments()[0].ID]
}

// kriSegment is the integrity member of a data segment of mode mode.
func kriSegment(mode string) map[string]any {
	return map[string]any{"type": mode, "journal_encryption": "none", "journal_integrity": "none"}
}

// The integrity modes of this package are those of the LUKS2 identifiers a
// policy names, so no mode is accepted here that a policy cannot refuse.
func TestIntegrityModesAreThePolicyNames(t *testing.T) {
	names := 0
	for _, id := range cryptoagility.LUKS2Identifiers() {
		if id.Kind == cryptoagility.KindLUKS2Integrity {
			names++
			assert.True(t, knownIntegrity(string(id.Name)), id.Name)
		}
	}
	assert.Len(t, volumeCiphers, names)
}

func TestNegotiateIntegrity(t *testing.T) {
	crypto := func(p *cryptoagility.Policy) VolumePolicy { return VolumePolicy{OperatorPolicy: p} }
	hmacs := krAllow(cryptoagility.UseLUKS2Integrity, "hmac(sha256)", "hmac(sha512)")
	tests := []struct {
		name    string
		params  VolumeParams
		policy  VolumePolicy
		cipher  string
		mode    string
		refused bool
	}{
		{name: "open mode is none", cipher: DefaultVolumeCipher, mode: IntegrityNone},
		{name: "HMAC-SHA256", params: VolumeParams{Integrity: IntegrityHMACSHA256}, cipher: DefaultVolumeCipher, mode: IntegrityHMACSHA256},
		{name: "HMAC-SHA512 with a 256-bit key", params: VolumeParams{Integrity: IntegrityHMACSHA512, KeySize: 256}, cipher: DefaultVolumeCipher, mode: IntegrityHMACSHA512},
		{name: "the mode the policy allows", params: VolumeParams{Integrity: IntegrityHMACSHA256}, policy: crypto(hmacs), cipher: DefaultVolumeCipher, mode: IntegrityHMACSHA256},
		{name: "a cipher policy keeps the mode", params: VolumeParams{Integrity: IntegrityHMACSHA256}, policy: crypto(krAllow(cryptoagility.UseLUKS2Cipher, kriCBC, DefaultVolumeCipher)), cipher: DefaultVolumeCipher, mode: IntegrityHMACSHA256},

		{name: "unknown", params: VolumeParams{Integrity: "hmac-sha256"}, refused: true},
		{name: "outside the policy", params: VolumeParams{Integrity: IntegrityHMACSHA256}, policy: crypto(krAllow(cryptoagility.UseLUKS2Integrity, "none")), refused: true},
		{name: "retired", params: VolumeParams{Integrity: IntegrityHMACSHA256}, policy: crypto(krRetired(cryptoagility.UseLUKS2Integrity, "none", "hmac(sha256)", time.Now().Add(time.Hour))), refused: true},
		{name: "open mode is not replaced by one the policy allows", policy: crypto(hmacs), refused: true},
		{name: "open cipher is not one the mode lacks", params: VolumeParams{Integrity: IntegrityHMACSHA256}, policy: crypto(krAllow(cryptoagility.UseLUKS2Cipher, kriCBC)), refused: true},
		{name: "the volume policy's ciphers", params: VolumeParams{Integrity: IntegrityHMACSHA256}, policy: VolumePolicy{Ciphers: []string{kriCBC}}, refused: true},
		{name: "HMAC with CBC", params: VolumeParams{Cipher: kriCBC, Integrity: IntegrityHMACSHA256}, refused: true},
		{name: "HMAC with GCM", params: VolumeParams{Cipher: kriGCM, Integrity: IntegrityHMACSHA512}, refused: true},
		{name: "aead with XTS", params: VolumeParams{Cipher: DefaultVolumeCipher, Integrity: IntegrityAEAD}, refused: true},
		{name: "aead with a 512-bit key", params: VolumeParams{KeySize: 512, Integrity: IntegrityAEAD}, refused: true},
		{name: "GCM without a mode", params: VolumeParams{Cipher: kriGCM}, refused: true},
	}
	if !fips140.Enabled() {
		aead := VolumeParams{Integrity: IntegrityAEAD}
		for name, policy := range map[string]VolumePolicy{
			"aead":                      {},
			"aead under a key size set": crypto(krAllow(cryptoagility.UseLUKS2KeySize, "256", "512")),
		} {
			tests = append(tests, struct {
				name    string
				params  VolumeParams
				policy  VolumePolicy
				cipher  string
				mode    string
				refused bool
			}{name: name, params: aead, policy: policy, cipher: kriGCM, mode: IntegrityAEAD})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.params.KDF = krKDF()
			got, err := tt.params.Negotiate(tt.policy)
			if tt.refused {
				require.ErrorIs(t, err, ErrAlgorithmNotAllowed)
				assert.Equal(t, VolumeParams{}, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.cipher, got.Cipher)
			assert.Equal(t, tt.mode, got.Integrity)
		})
	}
}

func TestProviderFromTokenIntegrity(t *testing.T) {
	svc := newKRService(t)
	node := newKRNode(t, true)
	token := krProvider(t, svc, node, "vol-key-1").Token()
	token.Keyslots = []int{0}
	for _, mode := range []string{IntegrityNone, IntegrityHMACSHA256, IntegrityHMACSHA512, IntegrityAEAD} {
		token.Members["integrity"] = json.RawMessage(`"` + mode + `"`)
		p, err := ProviderFromToken(token, svc.releaseFor(node.appraisal), node.recipient)
		require.NoError(t, err, mode)
		assert.JSONEq(t, `"`+mode+`"`, string(p.Token().Members["integrity"]))
	}
	for _, mode := range []string{"crc32c", "hmac-sha256", "HMAC(SHA256)", "poly1305"} {
		token.Members["integrity"] = json.RawMessage(`"` + mode + `"`)
		_, err := ProviderFromToken(token, svc.releaseFor(node.appraisal), node.recipient)
		require.ErrorIs(t, err, ErrInvalidReleaseToken, mode)
	}
}

// Each mode is recorded in the token and the header, and the volume opens,
// takes another keyslot and rotates its credential with it. The policy rates
// the cipher by its own key, not by the volume key that also holds the key
// of the HMAC.
func TestIntegrityEnrollUnlockRotate(t *testing.T) {
	for _, mode := range append([]string{IntegrityNone}, kriModes()...) {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			svc := newKRService(t)
			for _, id := range []string{"vol-key-1", "vol-key-2", "vol-key-3"} {
				svc.addKey(id)
			}
			node := newKRNode(t, true)
			release := svc.releaseFor(node.appraisal)
			v := kriVolume(t, krProvider(t, svc, node, "vol-key-1"), mode)
			assert.Equal(t, mode, kriHeaderMode(t, v))
			assert.Equal(t, []string{mode}, kriTokenModes(t, v))

			size := cryptoagility.Name("512")
			if mode == IntegrityAEAD {
				size = "256"
			}
			for _, policy := range []*cryptoagility.Policy{
				nil,
				krAllow(cryptoagility.UseLUKS2Integrity, cryptoagility.Name(mode)),
				krAllow(cryptoagility.UseLUKS2KeySize, size),
				krCryptoPolicy(cryptoagility.UsePolicy{Use: cryptoagility.UseLUKS2Cipher, MinStrength: 256}),
			} {
				key, err := UnlockWithRelease(ctx, v, release, node.recipient, policy)
				require.NoError(t, err)
				key.Destroy()
			}

			key, err := UnlockWithRelease(ctx, v, release, node.recipient)
			require.NoError(t, err)
			defer key.Destroy()
			second := krProvider(t, svc, node, "vol-key-2")
			_, err = Enroll(ctx, v, key, second, krKDF())
			require.NoError(t, err)
			_, err = RotateRelease(ctx, v, krProvider(t, svc, node, "vol-key-3"), krKDF())
			require.NoError(t, err)
			assert.Equal(t, []string{mode, mode}, kriTokenModes(t, v))
			assert.JSONEq(t, `"none"`, string(second.Token().Members["integrity"]), "the caller's provider serves another volume")

			calls := svc.callCount()
			other := krAllow(cryptoagility.UseLUKS2Integrity, "hmac(sha512)")
			if mode == IntegrityHMACSHA512 {
				other = krAllow(cryptoagility.UseLUKS2Integrity, "none")
			}
			_, err = UnlockWithRelease(ctx, v, release, node.recipient, other)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			assert.Equal(t, calls, svc.callCount(), "a mode outside the policy calls no release")
		})
	}
}

// A header whose integrity mode is not the token's is refused, in both
// directions, before a release is called, and no keyslot or token is
// written for it.
func TestIntegrityTokenAndHeaderDiffer(t *testing.T) {
	token := func(mode string) func(*testing.T, map[string]any) {
		return func(t *testing.T, m map[string]any) {
			for _, tok := range krMembers(t, m, "tokens") {
				tok["integrity"] = mode
			}
		}
	}
	tests := []struct {
		name string
		mode string
		edit func(*testing.T, map[string]any)
	}{
		{"token none, header HMAC", IntegrityHMACSHA256, token(IntegrityNone)},
		{"token HMAC, header none", IntegrityNone, token(IntegrityHMACSHA256)},
		{"token HMAC-SHA512, header HMAC-SHA256", IntegrityHMACSHA256, token(IntegrityHMACSHA512)},
		{"integrity taken out of the header", IntegrityHMACSHA256, func(t *testing.T, m map[string]any) {
			for _, segment := range krMembers(t, m, "segments") {
				delete(segment, "integrity")
			}
		}},
		{"integrity put into the header", IntegrityNone, func(t *testing.T, m map[string]any) {
			for _, segment := range krMembers(t, m, "segments") {
				segment["integrity"] = kriSegment(IntegrityHMACSHA256)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			svc := newKRService(t)
			svc.addKey("vol-key-1")
			svc.addKey("vol-key-2")
			node := newKRNode(t, true)
			release := svc.releaseFor(node.appraisal)
			v := kriVolume(t, krProvider(t, svc, node, "vol-key-1"), tt.mode)
			key, err := UnlockWithRelease(ctx, v, release, node.recipient)
			require.NoError(t, err)
			defer key.Destroy()
			edited := krEditHeader(t, kriHeaders(t, v), func(m map[string]any) { tt.edit(t, m) })
			kriWriteHeaders(t, v, edited)
			calls := svc.callCount()

			got, err := UnlockWithRelease(ctx, v, release, node.recipient)
			require.ErrorIs(t, err, ErrInvalidReleaseToken)
			assert.Nil(t, got)
			next := krProvider(t, svc, node, "vol-key-2")
			_, err = Enroll(ctx, v, key, next, krKDF())
			require.ErrorIs(t, err, ErrInvalidReleaseToken)
			_, err = RotateRelease(ctx, v, next, krKDF())
			require.ErrorIs(t, err, ErrInvalidReleaseToken)
			assert.Equal(t, calls, svc.callCount(), "no release is called")
			assert.Equal(t, edited, kriHeaders(t, v), "nothing is written")
		})
	}
}

// A provider that comes from the token of a volume of another mode writes no
// keyslot.
func TestEnrollRefusesProviderOfAnotherIntegrity(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	release := svc.releaseFor(node.appraisal)
	v := kriVolume(t, krProvider(t, svc, node, "vol-key-1"), IntegrityNone)
	key, err := UnlockWithRelease(ctx, v, release, node.recipient)
	require.NoError(t, err)
	defer key.Destroy()
	before, calls := kriHeaders(t, v), svc.callCount()

	tok := krProvider(t, svc, node, "vol-key-1").Token()
	tok.Keyslots = []int{0}
	tok.Members["integrity"] = json.RawMessage(`"hmac(sha256)"`)
	p, err := ProviderFromToken(tok, release, node.recipient)
	require.NoError(t, err)
	_, err = Enroll(ctx, v, key, p, krKDF())
	require.ErrorIs(t, err, ErrInvalidReleaseToken)
	assert.Equal(t, calls, svc.callCount())
	assert.Equal(t, before, kriHeaders(t, v))
}

// FIPS 140-3 mode refuses "aead" for a new volume and for one that exists,
// before its release is called, and keeps the HMAC modes.
func TestIntegrityAEADRefusedInFIPSMode(t *testing.T) {
	if !runUnderFIPS140(t, "on") {
		return
	}
	ctx := context.Background()
	_, err := VolumeParams{Integrity: IntegrityAEAD}.Negotiate(VolumePolicy{})
	require.ErrorIs(t, err, ErrAlgorithmNotAllowed)
	require.ErrorIs(t, err, luks2.ErrFIPSNotApproved)
	for _, mode := range kriModes() {
		_, err := VolumeParams{Integrity: mode}.Negotiate(VolumePolicy{})
		require.NoError(t, err, mode)
	}

	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := kriVolume(t, krProvider(t, svc, node, "vol-key-1"), IntegrityNone)
	calls := svc.callCount()
	kriWriteHeaders(t, v, krEditHeader(t, kriHeaders(t, v), func(m map[string]any) {
		for _, tok := range krMembers(t, m, "tokens") {
			tok["integrity"] = IntegrityAEAD
		}
		for _, segment := range krMembers(t, m, "segments") {
			segment["encryption"] = kriGCM
			segment["integrity"] = kriSegment(IntegrityAEAD)
		}
	}))
	_, err = UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient)
	require.ErrorIs(t, err, luks2.ErrFIPSNotApproved)
	assert.Equal(t, calls, svc.callCount(), "no release is called")
}
