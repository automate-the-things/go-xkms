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

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// overtakenCA is a CA whose key service holds another key under the TLS
// server's name once the certificate is issued.
type overtakenCA struct {
	*remoteKeyCA
	overtake func()
}

func (c *overtakenCA) IssueCertificateWithProfile(ctx context.Context, request *ca.CertificateRequest, profile string) (*ca.IssuedCertificate, error) {
	issued, err := c.remoteKeyCA.IssueCertificateWithProfile(ctx, request, profile)
	c.overtake()
	return issued, err
}

// TestEnsureTLSServerCert_KeyChangedAtIssuance requires startup to fail when
// the certificate was issued for another key than the one the server loads,
// and the next start to issue for the right one (go-xkms#3061).
func TestEnsureTLSServerCert_KeyChangedAtIssuance(t *testing.T) {
	for _, custody := range []types.KeyCustodyMode{types.KeyCustodyModeLocal, types.KeyCustodyModeExternal} {
		t.Run(string(custody), func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			s.config.CA.Identity[0].Keys[0].Custody = custody
			issuer.backend.key = nil
			changed := &overtakenCA{remoteKeyCA: issuer, overtake: func() { issuer.backend.key = newKey3061(t) }}

			err := s.ensureTLSServerCert(changed, types.StoreAWSKMS)
			var op *ErrTLSCertOp
			require.ErrorAs(t, err, &op)
			require.ErrorIs(t, err, errTLSServerKeyChanged)
			require.Nil(t, issuer.backend.cert, "the certificate is not stored for the key")

			require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
			requireServes(t, issuer)
		})
	}
}

// TestEnsureTLSServerCert_AdoptsBeforeIssuance requires a key that is taken
// over to have its record before the CA signs with it: the record says which
// version of the key that is.
func TestEnsureTLSServerCert_AdoptsBeforeIssuance(t *testing.T) {
	s, issuer := newRemoteKeyServer(t)
	recorded := false
	watched := &recordWatchingCA{remoteKeyCA: issuer, recorded: &recorded}

	require.NoError(t, s.ensureTLSServerCert(watched, types.StoreAWSKMS))
	require.True(t, recorded)
}

// recordWatchingCA notes whether the key has a record when it issues.
type recordWatchingCA struct {
	*remoteKeyCA
	recorded *bool
}

func (c *recordWatchingCA) IssueCertificateWithProfile(ctx context.Context, request *ca.CertificateRequest, profile string) (*ca.IssuedCertificate, error) {
	*c.recorded = c.backend.record
	return c.remoteKeyCA.IssueCertificateWithProfile(ctx, request, profile)
}
