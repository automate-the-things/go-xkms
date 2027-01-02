//go:build codec_json

// Copyright (c) 2025 Automate The Things, LLC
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

package handlers

import (
	"context"
	"crypto/x509"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
)

// rootCertKeys is a tenant CA key service that holds one root certificate.
type rootCertKeys struct {
	kms.TenantCAKeys
	root *x509.Certificate
}

func (k rootCertKeys) CACertificate(context.Context, string, string) (*x509.Certificate, error) {
	return k.root, nil
}

// A tenant root replaced since it signed the issuing intermediate is not
// that intermediate's parent, so the chain served leaves it out; the root
// that did sign it is served.
func TestAppendTenantIssuingChain_OnlyTheSigningRoot(t *testing.T) {
	root, intermediate, _ := issuingChainFixture(t)
	replaced, _, _ := issuingChainFixture(t)
	require.Equal(t, root.RawSubject, replaced.RawSubject, "the replacement has the same name and another key")
	info := &entities.SigningCAInfo{
		Type:           entities.SigningCATypeIntermediate,
		TenantID:       "tenant-1",
		IntermediateCA: &entities.TenantIntermediateCA{ID: "ca1", ParentType: "tenant"},
	}
	for _, tc := range []struct {
		name string
		root *x509.Certificate
		want []*x509.Certificate
	}{
		{"the root that signed the issuer", root, []*x509.Certificate{intermediate, root}},
		{"a replacement root", replaced, []*x509.Certificate{intermediate}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &RestService{tenantCAKeys: rootCertKeys{root: tc.root}, logger: slog.New(slog.DiscardHandler)}
			got := parsePEMChain(t, svc.appendTenantIssuingChain(context.Background(), nil, info, intermediate))
			require.Len(t, got, len(tc.want))
			for i, c := range tc.want {
				assert.True(t, c.Equal(got[i]), "certificate %d", i)
			}
		})
	}
}
