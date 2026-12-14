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

package deviceconfig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newECDSAKey(t *testing.T) crypto.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k.Public()
}

func newRSAKey(t *testing.T) crypto.PublicKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return k.Public()
}

func pkixDER(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return der
}

func pkixDigest(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	sum := sha256.Sum256(pkixDER(t, pub))
	return sum[:]
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	require.NoError(t, err)
	return mac
}

func TestDeviceConfiguration_Validate_NormalizesMAC(t *testing.T) {
	pub := newECDSAKey(t)
	for _, in := range []string{
		"AA:BB:CC:DD:EE:0F",
		"aa-bb-cc-dd-ee-0f",
		"aabb.ccdd.ee0f",
		"AABBCCDDEE0F",
	} {
		t.Run(in, func(t *testing.T) {
			cfg := &DeviceConfiguration{TenantID: "tenant-a", MAC: in, EKPublicKey: pkixDER(t, pub)}
			require.NoError(t, cfg.Validate())
			assert.Equal(t, "aa:bb:cc:dd:ee:0f", cfg.MAC)
		})
	}
}

func TestDeviceConfiguration_Validate_RefusesMalformedMAC(t *testing.T) {
	pub := newECDSAKey(t)
	for _, in := range []string{
		"",
		"aa:bb:cc:dd:ee",
		"aa:bb:cc:dd:ee:ff:00",
		"zz:bb:cc:dd:ee:ff",
		"aa:bb:cc:dd:ee:ff:00:11",
		"aa_bb_cc_dd_ee_ff",
	} {
		t.Run(in, func(t *testing.T) {
			cfg := &DeviceConfiguration{TenantID: "tenant-a", MAC: in, EKPublicKey: pkixDER(t, pub)}
			assert.ErrorIs(t, cfg.Validate(), ErrInvalidMAC)
		})
	}
}

func TestDeviceConfiguration_Validate_EKForms(t *testing.T) {
	pub := newRSAKey(t)
	der := pkixDER(t, pub)
	digest := pkixDigest(t, pub)

	t.Run("public key", func(t *testing.T) {
		cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: der}
		assert.NoError(t, cfg.Validate())
	})
	t.Run("digest", func(t *testing.T) {
		cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKDigest: digest}
		assert.NoError(t, cfg.Validate())
	})
	t.Run("neither", func(t *testing.T) {
		cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff"}
		assert.ErrorIs(t, cfg.Validate(), ErrEKRequired)
	})
	t.Run("both", func(t *testing.T) {
		cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: der, EKDigest: digest}
		assert.ErrorIs(t, cfg.Validate(), ErrEKAmbiguous)
	})
	t.Run("short digest", func(t *testing.T) {
		cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKDigest: digest[:31]}
		assert.ErrorIs(t, cfg.Validate(), ErrInvalidEKDigest)
	})
	t.Run("unparsable public key", func(t *testing.T) {
		cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: der[:len(der)-4]}
		assert.ErrorIs(t, cfg.Validate(), ErrInvalidEKPublicKey)
	})
}

func TestDeviceConfiguration_Validate_RequiresTenant(t *testing.T) {
	cfg := &DeviceConfiguration{MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: pkixDER(t, newECDSAKey(t))}
	assert.ErrorIs(t, cfg.Validate(), ErrTenantRequired)
}

func TestDeviceConfiguration_Matches(t *testing.T) {
	ecKey := newECDSAKey(t)
	rsaKey := newRSAKey(t)
	other := newECDSAKey(t)
	mac := mustMAC(t, "aa:bb:cc:dd:ee:ff")
	otherMAC := mustMAC(t, "aa:bb:cc:dd:ee:00")

	byKey := &DeviceConfiguration{TenantID: "t", MAC: "AA-BB-CC-DD-EE-FF", EKPublicKey: pkixDER(t, ecKey)}
	require.NoError(t, byKey.Validate())
	byDigest := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKDigest: pkixDigest(t, rsaKey)}
	require.NoError(t, byDigest.Validate())

	assert.True(t, byKey.Matches(ecKey, mac), "stored key")
	assert.True(t, byDigest.Matches(rsaKey, mac), "key whose digest is stored")

	assert.False(t, byKey.Matches(other, mac), "different key")
	assert.False(t, byDigest.Matches(other, mac), "different key against digest")
	assert.False(t, byKey.Matches(ecKey, otherMAC), "different MAC")
	assert.False(t, byDigest.Matches(rsaKey, otherMAC), "different MAC against digest")
	assert.False(t, byKey.Matches(nil, mac), "nil key")
	assert.False(t, byDigest.Matches(nil, mac), "nil key against digest")
	assert.False(t, byKey.Matches(ecKey, nil), "nil MAC")
}


// A typed nil key held in crypto.PublicKey passes an interface nil check;
// DigestEK and Matches must fail it, never dereference it.
func TestDigestEK_TypedNilKeys(t *testing.T) {
	mac := mustMAC(t, "aa:bb:cc:dd:ee:ff")
	cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: pkixDER(t, newECDSAKey(t))}
	require.NoError(t, cfg.Validate())
	for name, key := range map[string]crypto.PublicKey{
		"rsa":   (*rsa.PublicKey)(nil),
		"ecdsa": (*ecdsa.PublicKey)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err := DigestEK(key)
				assert.ErrorIs(t, err, ErrInvalidEKPublicKey)
				assert.False(t, cfg.Matches(key, mac))
			})
		})
	}
}

// A template the client could not download is refused when it is defined.
func TestDeviceConfiguration_Validate_TemplateSize(t *testing.T) {
	der := pkixDER(t, newECDSAKey(t))
	atLimit := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: der, Template: make([]byte, MaxTemplateSize)}
	require.NoError(t, atLimit.Validate())
	over := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: der, Template: make([]byte, MaxTemplateSize+1)}
	assert.ErrorIs(t, over.Validate(), ErrTemplateTooLarge)
}

func TestDeviceConfiguration_EntityID(t *testing.T) {
	cfg := &DeviceConfiguration{TenantID: "t", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: pkixDER(t, newECDSAKey(t))}
	require.NoError(t, cfg.Validate())
	id := cfg.EntityID()
	assert.NotZero(t, id)
	assert.Equal(t, id, cfg.EntityID(), "stable")

	cfg.SetEntityID(42)
	assert.Equal(t, uint64(42), cfg.EntityID())
}

func TestParseMAC(t *testing.T) {
	for _, in := range []string{"aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "AABBCCDDEEFF", "aabb.ccdd.eeff"} {
		mac, err := ParseMAC(in)
		require.NoError(t, err, in)
		assert.Equal(t, "aa:bb:cc:dd:ee:ff", mac.String(), in)
	}
	for _, in := range []string{"", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00:11", "zzbbccddeeff", "not-a-mac"} {
		_, err := ParseMAC(in)
		assert.ErrorIs(t, err, ErrInvalidMAC, in)
	}
}
