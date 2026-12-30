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
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
)

// An emptied store-backed format stays registered and refuses attestations;
// a root imported later anchors the next verification without a restart.
func TestSignCSR_Attestation_EmptyStorePoolTakesImportWithoutRestart(t *testing.T) {
	const format = "yubikey-piv"
	svc := setupServiceWithCA(t, &mockCA{
		signCSRCert: createSelfSignedCert(t),
		cert:        createSelfSignedCert(t),
	})
	store, err := truststore.NewDAOStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	require.NoError(t, err)
	svc.SetTrustRootStore(store)

	verifier := attestation.NewVerifier(nil,
		attestation.WithTrustStore(store, nil),
		attestation.WithChainPurpose(truststore.PurposeUserCA))
	require.NoError(t, svc.SetAttestationVerifiers(map[string]*attestation.Verifier{format: verifier}),
		"a store-backed format with no roots yet must be accepted")
	assert.Contains(t, svc.AttestationFormats(), format)

	genuine := newValidAttestationChain(t, "Vendor")
	_, err = signCSRWithAttestation(t, svc, format, genuine.wire(), genuine.leafKey)
	require.Error(t, err, "an empty anchor pool refuses every attestation")

	_, err = svc.TrustRootImport(systemCtx(), &transport.TrustRootImportRequest{
		PEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: genuine.rootDER})),
		Purpose: string(truststore.PurposeUserCA),
		Source:  "test",
	})
	require.NoError(t, err)

	resp, err := signCSRWithAttestation(t, svc, format, genuine.wire(), genuine.leafKey)
	require.NoError(t, err, "the imported root anchors the attestation without a restart")
	assert.NotEmpty(t, resp.CertificatePEM)
}
