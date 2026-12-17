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
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With a format registry, ak-root and ek-root are endorsement kinds because
// an entry names them; reference-signer and android-root stay; a kind no
// entry names is refused by its name.
// entryOf is a registry entry naming purposes, with a verifier this
// package never calls.
func entryOf(name format.Name, class string, purposes ...string) format.Entry {
	return format.Entry{Name: name, Class: class, RootPurposes: purposes, Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
		return nil, errors.New("not called")
	})}
}

func TestEndorsementKinds_ComeFromTheRegistry(t *testing.T) {
	reg, err := format.NewRegistry(entryOf("tpm", "tpm", "ak-root"))
	require.NoError(t, err)
	kinds := kindsOf(reg)
	assert.Equal(t, map[EndorsementKind]bool{
		EndorsementReferenceSigner: true,
		EndorsementAndroidRoot:     true,
		EndorsementAKRoot:          true,
	}, kinds)

	_, _, err = canonicalEndorsementOf(kinds, &PutEndorsementRequest{Name: "r", Kind: EndorsementEKRoot, CertificatePEM: []byte("x")})
	var invalid *EndorsementInvalidError
	require.ErrorAs(t, err, &invalid)
	assert.Contains(t, invalid.Reason, `"ek-root"`)

	full, err := format.NewRegistry(entryOf("tpm", "tpm", "ak-root", "ek-root"))
	require.NoError(t, err)
	assert.Equal(t, endorsementKinds, kindsOf(full), "the registered formats keep every stored kind")
}
