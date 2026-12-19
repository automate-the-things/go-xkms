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
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// cloudShapedBackend wraps a real backend and, once hide is set, answers
// GetKey the way a cloud KMS does -- no private key handle -- while Signer
// still works. nilKey picks the "nil, nil" answer over the composite
// backend's *ErrPublicKeyExtraction, the error a non-extractable key gives.
type cloudShapedBackend struct {
	Backend
	hide   bool
	nilKey bool
}

func (c *cloudShapedBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if !c.hide {
		return c.Backend.GetKey(ctx, attrs)
	}
	if c.nilKey {
		return nil, nil
	}
	return nil, &ErrPublicKeyExtraction{Algorithm: "ECDSA"}
}

// TestListKeyVersions_PublicKeyFromSigner is the #3260 regression: a backend
// whose GetKey hands out no private key (AWS/GCP/Azure KMS) still lists each
// live version's public key, read from the version's signer.
func TestListKeyVersions_PublicKeyFromSigner(t *testing.T) {
	for _, tc := range []struct {
		name   string
		nilKey bool
	}{
		{"get key refuses", false},
		{"get key returns nil", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := setupDeriveService(t)
			wrapped := &cloudShapedBackend{Backend: svc.backends["software"], nilKey: tc.nilKey}
			svc.backends["software"] = wrapped

			genKey(t, svc, "", "kms-signer", "ecdsa", 0)
			rotate(t, svc, "", "kms-signer")
			wrapped.hide = true

			resp, err := svc.ListKeyVersions(context.Background(), &transport.ListKeyVersionsRequest{
				Backend: "software", KeyID: "kms-signer",
			})
			require.NoError(t, err)
			require.Len(t, resp.Versions, 2)
			for _, v := range resp.Versions {
				require.NotEmpty(t, v.PublicKeyPEM, "version %d lists no public key", v.Version)
				block, _ := pem.Decode([]byte(v.PublicKeyPEM))
				require.NotNil(t, block)
				pub, err := x509.ParsePKIXPublicKey(block.Bytes)
				require.NoError(t, err)
				_, ok := pub.(*ecdsa.PublicKey)
				assert.True(t, ok, "version %d: %T", v.Version, pub)
			}
		})
	}
}

// schemeStampingBackend wraps a real backend and records scheme as the
// signature scheme of every key it lists, as a backend that binds each key
// to one scheme (a cloud KMS key spec, a TPM key's scheme) does.
type schemeStampingBackend struct {
	Backend
	scheme x509.SignatureAlgorithm
}

func (b *schemeStampingBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	listed, err := b.Backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range listed {
		a.SignatureAlgorithm = b.scheme
	}
	return listed, nil
}

// TestListKeyVersions_CarriesTheSignatureScheme is the #3260 listing half:
// each live version reports the signature scheme its backend records, since
// an RSA public key cannot tell PKCS #1 v1.5 from PSS.
func TestListKeyVersions_CarriesTheSignatureScheme(t *testing.T) {
	svc := setupDeriveService(t)
	stamped := &schemeStampingBackend{Backend: svc.backends["software"]}
	svc.backends["software"] = stamped
	genKey(t, svc, "", "rsa-signer", "rsa", 2048)

	list := func() transport.KeyVersionInfo {
		t.Helper()
		resp, err := svc.ListKeyVersions(context.Background(), &transport.ListKeyVersionsRequest{
			Backend: "software", KeyID: "rsa-signer",
		})
		require.NoError(t, err)
		require.Len(t, resp.Versions, 1)
		return resp.Versions[0]
	}

	assert.Empty(t, list().SignatureAlgorithm, "a backend that records no scheme lists none")

	stamped.scheme = x509.SHA256WithRSAPSS
	assert.Equal(t, "SHA256-RSA-PSS", list().SignatureAlgorithm)
}
