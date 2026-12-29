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
	"crypto"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// awaitingCA is a CA under an offline root: it reads as waiting for its
// issuer certificate until an issuing call has made the CAs under it, which
// works once the issuer has been imported.
type awaitingCA struct {
	*remoteKeyCA
	imported, ready bool
}

func (c *awaitingCA) resume(provision bool) error {
	if c.imported && provision {
		c.ready = true
	}
	if !c.ready {
		return ca.ErrAwaitingIssuedCA
	}
	return nil
}

func (c *awaitingCA) CACertificate() (*x509.Certificate, error) {
	if err := c.resume(false); err != nil {
		return nil, err
	}
	return c.remoteKeyCA.CACertificate()
}

func (c *awaitingCA) IssueCertificateForKey(_ context.Context, _ *ca.CertificateRequest, publicKey crypto.PublicKey) (*ca.IssuedCertificate, error) {
	if err := c.resume(true); err != nil {
		return nil, err
	}
	if publicKey == nil {
		return nil, ca.ErrPublicKeyRequired
	}
	return nil, errors.New("the server's certificate is issued by profile")
}

func (c *awaitingCA) IssueCertificateWithProfile(ctx context.Context, request *ca.CertificateRequest, profile string) (*ca.IssuedCertificate, error) {
	if err := c.resume(true); err != nil {
		return nil, err
	}
	return c.remoteKeyCA.IssueCertificateWithProfile(ctx, request, profile)
}

func newAwaitingServer(t *testing.T) (*Server, *awaitingCA) {
	t.Helper()
	s, issuer := newRemoteKeyServer(t)
	s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
	issuer.backend.key = nil
	return s, &awaitingCA{remoteKeyCA: issuer}
}

// TestEnsureTLSServerCert_AwaitingIssuer requires a server whose CA waits for
// its issuer certificate to say so and to make no TLS key: the operator can
// import the issuer only when startup names that as the reason, whatever the
// key service thinks of the key (go-xkms#3061).
func TestEnsureTLSServerCert_AwaitingIssuer(t *testing.T) {
	refused := errors.New("the key policy refuses the key")

	t.Run("key service refuses the TLS key", func(t *testing.T) {
		s, issuer := newAwaitingServer(t)
		issuer.backend.createErr = refused

		err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
		require.ErrorIs(t, err, ca.ErrAwaitingIssuedCA)
		require.NotErrorIs(t, err, refused)
	})

	t.Run("no key is made", func(t *testing.T) {
		s, issuer := newAwaitingServer(t)

		require.ErrorIs(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS), ca.ErrAwaitingIssuedCA)
		require.Nil(t, issuer.backend.key)
	})

	t.Run("a certificate to replace is kept", func(t *testing.T) {
		s, issuer := newAwaitingServer(t)
		b := issuer.backend
		b.key, b.record = newKey3061(t), true
		cert, err := certForKey(b.key, &ca.SubjectAlternativeNames{DNS: []string{"old-name"}})
		require.NoError(t, err)
		b.cert, issuer.stored = cert, cert

		require.ErrorIs(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS), ca.ErrAwaitingIssuedCA)
		require.Equal(t, cert, b.cert)
		require.Equal(t, cert, issuer.stored)
	})

	t.Run("issuer imported", func(t *testing.T) {
		s, issuer := newAwaitingServer(t)
		issuer.imported = true

		require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
		require.NotNil(t, issuer.backend.cert)
		require.Equal(t, &issuer.backend.key.PublicKey, issuer.backend.cert.PublicKey)
	})
}

// unreadableCA is a CA whose own certificate cannot be read.
type unreadableCA struct {
	*remoteKeyCA
	err error
}

func (c *unreadableCA) CACertificate() (*x509.Certificate, error) { return nil, c.err }

// TestEnsureTLSServerCert_UnreadableCAMakesNoKey requires any other reason
// for which the CA is not ready to stop startup before a TLS key is made.
func TestEnsureTLSServerCert_UnreadableCAMakesNoKey(t *testing.T) {
	s, issuer := newRemoteKeyServer(t)
	s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
	issuer.backend.key = nil
	sealed := errors.New("keystore sealed")

	require.ErrorIs(t, s.ensureTLSServerCert(&unreadableCA{remoteKeyCA: issuer, err: sealed}, types.StoreAWSKMS), sealed)
	require.Nil(t, issuer.backend.key)
}

// TestEnsureTLSServerCert_InvalidRequestMakesNoKey requires a request the CA
// is bound to refuse to be refused before a TLS key is made for it.
func TestEnsureTLSServerCert_InvalidRequestMakesNoKey(t *testing.T) {
	s, issuer := newRemoteKeyServer(t)
	s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
	s.config.CA.DefaultValidityDays = -1
	issuer.backend.key = nil

	require.Error(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
	require.Nil(t, issuer.backend.key)
	_, err := issuer.CertStore().GetCertificate("test-cn")
	require.ErrorIs(t, err, certstore.ErrCertNotFound)
}
