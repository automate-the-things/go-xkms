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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// copyRSASourceWithUnknownSize sets up a source backend holding an RSA key of
// the given modulus whose stored attributes carry a size of 0, the way
// several backends list a key whose size they do not record, and returns the
// service and the destination provider.
func copyRSASourceWithUnknownSize(t *testing.T, bits int) (*XKMSService, *boostIEKeyProvider) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)

	srcKP := newBoostIEKeyProvider()
	srcStore := newMockKeyStore("hw-source")
	srcStore.backend = srcKP

	dstKP := newBoostIEKeyProvider()
	dstStore := newMockKeyStore("software-dest")
	dstStore.backend = dstKP

	require.NoError(t, Initialize(&ServiceConfig{
		Backends: map[string]Backend{
			"hw-source":     srcStore,
			"software-dest": dstStore,
		},
		DefaultBackend: "software-dest",
	}))
	svc, err := Get()
	require.NoError(t, err)

	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	attrs := &types.KeyAttributes{
		CN:            "rsa-key",
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 0},
		Exportable:    true,
	}
	srcStore.keys[attrs.CN] = key
	srcStore.keyAttrs[attrs.CN] = attrs
	srcKP.keys[attrs.CN] = key
	srcKP.keyAttrs[attrs.CN] = attrs
	return svc, dstKP
}

// TestCopyKeyRefusesSubFloorRSASourceWithUnknownSize proves CopyKey checks
// the source key's real RSA modulus when its stored size is 0: a 1024-bit key
// listed without a size is refused like one listed as 1024 bits, before the
// destination receives anything (go-xkms#2510).
func TestCopyKeyRefusesSubFloorRSASourceWithUnknownSize(t *testing.T) {
	svc, dstKP := copyRSASourceWithUnknownSize(t, 1024)

	_, err := svc.CopyKey(context.Background(), &transport.CopyKeyRequest{
		SourceBackend: "hw-source",
		SourceKeyID:   "rsa-key",
		DestBackend:   "software-dest",
		DestKeyID:     "rsa-key-copy",
	})
	require.Error(t, err)
	var validation *ErrValidation
	require.ErrorAs(t, err, &validation, "unexpected error: %v", err)
	assert.True(t, errors.Is(err, ErrInvalidKeyAttributes))

	_, imported := dstKP.importedKeys["rsa-key-copy"]
	assert.False(t, imported,
		"the destination must never receive an import of a source key below the RSA floor")
}

// TestCopyKeyAcceptsFloorRSASourceWithUnknownSize proves a source at the RSA
// floor whose stored size is 0 is copied.
func TestCopyKeyAcceptsFloorRSASourceWithUnknownSize(t *testing.T) {
	svc, dstKP := copyRSASourceWithUnknownSize(t, types.RSAKeySize2048)

	resp, err := svc.CopyKey(context.Background(), &transport.CopyKeyRequest{
		SourceBackend: "hw-source",
		SourceKeyID:   "rsa-key",
		DestBackend:   "software-dest",
		DestKeyID:     "rsa-key-copy",
	})
	require.NoError(t, err)
	assert.True(t, resp.Success)

	_, imported := dstKP.importedKeys["rsa-key-copy"]
	assert.True(t, imported, "the destination must receive the copy")
}
