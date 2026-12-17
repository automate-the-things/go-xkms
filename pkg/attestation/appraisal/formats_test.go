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

package appraisal

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With a format registry, ak-root, ek-root and android-root are endorsement
// kinds because an entry names them; reference-signer stays; a kind no entry
// names is refused by its name.
func TestEndorsementKinds_ComeFromTheRegistry(t *testing.T) {
	reg, err := format.NewRegistry(format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{"ak-root"}})
	require.NoError(t, err)
	kinds := kindsOf(reg)
	assert.Equal(t, map[EndorsementKind]bool{
		EndorsementReferenceSigner: true,
		EndorsementAKRoot:          true,
	}, kinds)

	_, _, err = canonicalEndorsementOf(kinds, &PutEndorsementRequest{Name: "r", Kind: EndorsementAndroidRoot, CertificatePEM: []byte("x")})
	var androidInvalid *EndorsementInvalidError
	require.ErrorAs(t, err, &androidInvalid, "android-root is a kind only when a registered format names it")
	assert.Contains(t, androidInvalid.Reason, `"android-root"`)

	_, _, err = canonicalEndorsementOf(kinds, &PutEndorsementRequest{Name: "r", Kind: EndorsementEKRoot, CertificatePEM: []byte("x")})
	var invalid *EndorsementInvalidError
	require.ErrorAs(t, err, &invalid)
	assert.Contains(t, invalid.Reason, `"ek-root"`)

	full, err := format.NewRegistry(
		format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{"ak-root", "ek-root"}},
		format.Entry{Name: "android-key-attestation", Class: "trustzone", RootPurposes: []string{"android-root"}},
	)
	require.NoError(t, err)
	assert.Equal(t, endorsementKinds, kindsOf(full), "the registered formats keep every stored kind")
}


// The appraiser reads its format registry when an endorsement arrives, not
// when it was built: a format registered later makes its root purpose an
// endorsement kind at once.
func TestEndorsementKinds_FollowTheRegistryLive(t *testing.T) {
	w := newVerifierWorld(t)
	reg, err := format.NewRegistry(format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{"ak-root"}})
	require.NoError(t, err)
	app, err := NewAppraiser(w.app.store, WithFormats(reg))
	require.NoError(t, err)

	req := &PutEndorsementRequest{Name: "test-ca", Kind: "test-root", CertificatePEM: w.akCA.CertificatePEM()}
	_, err = app.PutEndorsement(w.ctx, w.tenant, req)
	var invalid *EndorsementInvalidError
	require.ErrorAs(t, err, &invalid)

	require.NoError(t, reg.Register(format.Entry{Name: "test-format", Class: "test", RootPurposes: []string{"test-root"}}))
	_, err = app.PutEndorsement(w.ctx, w.tenant, req)
	require.NoError(t, err)
}
