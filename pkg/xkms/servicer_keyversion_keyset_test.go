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
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The version listing is what a verifier builds its trust set from
// (signing.KeySet): it reports the key's own status, every listed version's
// public key whatever the backend's GetKey returns, and the signing scheme
// the version's key records.

func listVersions(t *testing.T, svc *XKMSService, keyID string) *transport.ListKeyVersionsResponse {
	t.Helper()
	resp, err := svc.ListKeyVersions(context.Background(), &transport.ListKeyVersionsRequest{Backend: "software", KeyID: keyID})
	require.NoError(t, err)
	return resp
}

func TestListKeyVersions_ReportsTheKeyStatus(t *testing.T) {
	svc := keyManagementService(t)
	assert.Equal(t, string(keypolicy.StatusEnabled), listVersions(t, svc, "signer").KeyStatus)

	_, err := svc.RevokeKey(context.Background(), &transport.RevokeKeyRequest{Backend: "software", KeyID: "signer", Reason: "compromised"})
	require.NoError(t, err)
	resp := listVersions(t, svc, "signer")
	assert.Equal(t, string(keypolicy.StatusRevoked), resp.KeyStatus, "a revoked key is listed as revoked")
	require.Len(t, resp.Versions, 1)
	assert.Equal(t, transport.KeyVersionEnabled, resp.Versions[0].State, "the version's own record is unchanged")
}

func TestListKeyVersions_NonExtractableKeyListsItsPublicKey(t *testing.T) {
	svc := setupNonExtractableService(t)
	ctx := context.Background()
	genKey(t, svc, "", "signer", "ecdsa", 0)
	_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)

	resp := listVersions(t, svc, "signer")
	require.Len(t, resp.Versions, 2)
	for _, v := range resp.Versions {
		require.NotEmpty(t, v.PublicKeyPEM, "version %d of a non-extractable key lists its public key", v.Version)
		block, _ := pem.Decode([]byte(v.PublicKeyPEM))
		require.NotNil(t, block)
		want, err := svc.GetPublicKey(ctx, &transport.GetPublicKeyRequest{Backend: "software", KeyID: "signer", Version: uint64(v.Version)})
		require.NoError(t, err)
		assert.Equal(t, want.PublicKey, block.Bytes, "version %d lists its own public key", v.Version)
	}
}

// schemeRecordingProvider lists every asymmetric key with a fixed signing
// scheme, as the TPM2 backend lists a key created with a fixed scheme.
type schemeRecordingProvider struct {
	types.KeyProvider
	scheme x509.SignatureAlgorithm
}

func (p schemeRecordingProvider) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := p.KeyProvider.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*types.KeyAttributes, 0, len(keys))
	for _, k := range keys {
		if k != nil && !k.IsSymmetric() {
			c := *k
			c.SignatureAlgorithm = p.scheme
			k = &c
		}
		out = append(out, k)
	}
	return out, nil
}

func TestListKeyVersions_CarriesTheRecordedScheme(t *testing.T) {
	svc := setupWrappedProviderService(t, func(p types.KeyProvider) types.KeyProvider {
		return schemeRecordingProvider{KeyProvider: p, scheme: x509.SHA384WithRSAPSS}
	})
	genKey(t, svc, "", "signer", "rsa", 2048)
	resp := listVersions(t, svc, "signer")
	require.Len(t, resp.Versions, 1)
	assert.Equal(t, string(types.SigSHA384WithRSAPSS), resp.Versions[0].SignatureAlgorithm)
}

func TestListKeyVersions_NoRecordedSchemeListsNone(t *testing.T) {
	svc := keyManagementService(t)
	resp := listVersions(t, svc, "signer")
	require.Len(t, resp.Versions, 1)
	assert.Empty(t, resp.Versions[0].SignatureAlgorithm, "a key that fixes no scheme lists none")
}

func TestSignatureSchemeName(t *testing.T) {
	for alg, want := range map[x509.SignatureAlgorithm]types.SignatureAlgorithmName{
		x509.UnknownSignatureAlgorithm:      "",
		types.UnsupportedSignatureAlgorithm: types.SigUnsupported,
		x509.SHA256WithRSA:                  types.SigSHA256WithRSA,
		x509.SHA384WithRSA:                  types.SigSHA384WithRSA,
		x509.SHA512WithRSA:                  types.SigSHA512WithRSA,
		x509.SHA256WithRSAPSS:               types.SigSHA256WithRSAPSS,
		x509.SHA384WithRSAPSS:               types.SigSHA384WithRSAPSS,
		x509.SHA512WithRSAPSS:               types.SigSHA512WithRSAPSS,
		x509.ECDSAWithSHA256:                types.SigECDSAWithSHA256,
		x509.ECDSAWithSHA384:                types.SigECDSAWithSHA384,
		x509.ECDSAWithSHA512:                types.SigECDSAWithSHA512,
		x509.PureEd25519:                    types.SigEd25519,
	} {
		assert.Equal(t, string(want), signatureSchemeName(alg), "%v", alg)
	}
}
