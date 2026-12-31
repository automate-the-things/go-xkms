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
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestEnsureTLSServerCert_ValidityPeriod restarts with a TLS server
// certificate that has the configured names, each of them twice, and its own
// key: it is kept while it is valid and replaced once it has expired, whether
// the server finds it in its backend or only in the CA's store
// (go-xkms#3061).
func TestEnsureTLSServerCert_ValidityPeriod(t *testing.T) {
	for name, tc := range map[string]struct {
		inBackend bool
		left      time.Duration // from now to the end of the certificate
		kept      bool
	}{
		"backend, expired":  {inBackend: true, left: -time.Minute},
		"backend, valid":    {inBackend: true, left: time.Hour, kept: true},
		"CA store, expired": {left: -time.Minute},
		"CA store, valid":   {left: time.Hour, kept: true},
		"backend, not yet":  {inBackend: true, left: 48 * time.Hour},
		"CA store, not yet": {left: 48 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			dns, ips := s.serverCertSANs("test-cn", false)
			sans := &ca.SubjectAlternativeNames{DNS: append(dns, dns...)}
			for _, ip := range append(ips, ips...) {
				sans.IPs = append(sans.IPs, ip.String())
			}
			stored, err := certForKeyUntil(issuer.backend.key, sans, time.Now().Add(tc.left))
			require.NoError(t, err)
			issuer.stored, issuer.backend.record = stored, true
			if tc.inBackend {
				issuer.backend.cert = stored
			}

			require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
			requireServes(t, issuer)
			require.Equal(t, tc.kept, stored.Equal(issuer.stored), "whether the certificate is kept")
			require.True(t, withinValidity(issuer.stored, time.Now()), "the served certificate is valid")
		})
	}
}

// rsaKeyService is a key service that holds an RSA key an operator made for
// the server. It finds the key by its name whatever the attributes ask for,
// and signs with the algorithm of the attributes, as AWS KMS does.
type rsaKeyService struct {
	remoteKeyBackend
	key *rsa.PrivateKey
}

func (b *rsaKeyService) GetKey(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return b.key, nil
}

func (b *rsaKeyService) Signer(_ context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	return kmsLikeSigner{Signer: b.key, algorithm: attrs.KeyAlgorithm}, nil
}

func (b *rsaKeyService) AdoptKey(context.Context, *types.KeyAttributes) error { return nil }

// rsaKeyCA issues as ca.CA does: for the attributes on the request, or for an
// ECDSA key when it has none.
type rsaKeyCA struct {
	remoteKeyCA
	service *rsaKeyService
}

func (c *rsaKeyCA) CertStore() certstore.CertStore { return remoteKeyCertStore{ca: &c.remoteKeyCA} }

func (c *rsaKeyCA) TLSCertificate(context.Context, *types.KeyAttributes) (tls.Certificate, error) {
	if c.service.cert == nil {
		return tls.Certificate{}, xkms.ErrCertNotFound
	}
	return tls.Certificate{Certificate: [][]byte{c.service.cert.Raw}, PrivateKey: c.service.key}, nil
}

func (c *rsaKeyCA) IssueCertificateWithProfile(ctx context.Context, request *ca.CertificateRequest, _ string) (*ca.IssuedCertificate, error) {
	if request.KeyAttributes == nil {
		request.KeyAttributes = tlsServerKeyAttributes(request.Subject.CommonName)
	}
	signer, err := c.service.Signer(ctx, request.KeyAttributes)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, signer)
	if err != nil {
		return nil, errors.Join(ca.ErrCSRGenerationFailed, err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	c.stored, err = selfIssuedLeaf(signer, csr.PublicKey, request.SANS, time.Now().Add(time.Hour))
	return &ca.IssuedCertificate{Certificate: c.stored}, err
}

// selfIssuedLeaf returns a certificate of one day for pub that key signed.
func selfIssuedLeaf(key crypto.Signer, pub crypto.PublicKey, sans *ca.SubjectAlternativeNames, notAfter time.Time) (*x509.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(notAfter.UnixNano()),
		Subject:      pkix.Name{CommonName: "test-cn"},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
		DNSNames:     sans.DNS,
	}
	for _, ip := range sans.IPs {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// configuredSANs returns the names s wants on its certificate.
func configuredSANs(s *Server) *ca.SubjectAlternativeNames {
	dns, ips := s.serverCertSANs("test-cn", false)
	sans := &ca.SubjectAlternativeNames{DNS: dns}
	for _, ip := range ips {
		sans.IPs = append(sans.IPs, ip.String())
	}
	return sans
}

// TestEnsureTLSServerCert_ExpiredLeafOverRSAKey requires an expired
// certificate for an RSA key an operator made to be replaced by one for the
// same key. The CA asks for an ECDSA key when the request does not say
// otherwise, and a key service then refuses to sign (go-xkms#3061).
func TestEnsureTLSServerCert_ExpiredLeafOverRSAKey(t *testing.T) {
	expired := time.Now().Add(-time.Minute)
	rsaCAKey := &types.KeyConfig{KeyAlgorithm: types.AlgorithmRSA, RSAConfig: &types.RSAConfig{KeySize: 2048}}

	for _, custody := range []types.KeyCustodyMode{types.KeyCustodyModeLocal, types.KeyCustodyModeExternal} {
		t.Run("key service, custody "+string(custody), func(t *testing.T) {
			s, base := newRemoteKeyServer(t)
			caKey := *rsaCAKey
			caKey.StoreType, caKey.Custody = types.StoreAWSKMS, custody
			s.config.CA.Identity[0].Keys[0] = &caKey
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			service := &rsaKeyService{key: key}
			service.cert, err = selfIssuedLeaf(key, key.Public(), configuredSANs(s), expired)
			require.NoError(t, err)
			s.backends = map[string]xkms.Backend{string(types.StoreAWSKMS): service}
			issuer := &rsaKeyCA{remoteKeyCA: remoteKeyCA{mockTrustedCA: base.mockTrustedCA, stored: service.cert}, service: service}

			require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
			require.True(t, withinValidity(service.cert, time.Now()), "the certificate is replaced")
			require.True(t, key.PublicKey.Equal(service.cert.PublicKey), "it is for the operator's key")
			require.Empty(t, service.created, "no key is made")
		})
	}

	// The store of a real CA takes no expired certificate, so this one is
	// replaced for its names.
	t.Run("software key, other names", func(t *testing.T) {
		s := newClusterTLSServer(t)
		s.config.CA.Identity[0].Keys[0] = rsaCAKey
		s.config.TLS.Enabled = false
		openInMemoryDatastore(t, s)
		require.NoError(t, s.initializeCA())
		attrs, err := s.operatorTLSServerKeyAttributes("test-cn")
		require.NoError(t, err)
		_, err = s.ca.KeyStore().GenerateRSA(t.Context(), attrs)
		require.NoError(t, err)
		signer, err := s.ca.KeyStore().Signer(t.Context(), attrs)
		require.NoError(t, err)
		old, err := selfIssuedLeaf(signer, signer.Public(), &ca.SubjectAlternativeNames{DNS: []string{"old.example"}}, time.Now().Add(time.Hour))
		require.NoError(t, err)
		require.NoError(t, s.ca.CertStore().StoreCertificate(old))

		require.NoError(t, s.ensureTLSServerCert(s.ca, types.StoreSoftware))
		served, err := s.loadCATLSServerCert()
		require.NoError(t, err)
		leaf := tlsLeaf(served)
		require.NotEqual(t, old.Raw, leaf.Raw, "the certificate is replaced")
		require.True(t, tlsKeyMatchesLeaf(served))
		require.Equal(t, signer.Public(), leaf.PublicKey, "it is for the operator's key")
		_, err = s.ca.KeyStore().GetKey(t.Context(), tlsServerKeyAttributes("test-cn"))
		require.ErrorIs(t, err, backendpkg.ErrKeyNotFound, "no second key is made")
	})

	t.Run("key of a third algorithm", func(t *testing.T) {
		s, base := newRemoteKeyServer(t)
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		service := &rsaKeyService{key: key}
		old, err := selfIssuedLeaf(key, key.Public(), configuredSANs(s), expired)
		require.NoError(t, err)
		service.cert = old
		s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
		s.backends = map[string]xkms.Backend{string(types.StoreAWSKMS): service}
		issuer := &rsaKeyCA{remoteKeyCA: remoteKeyCA{mockTrustedCA: base.mockTrustedCA, stored: old}, service: service}

		err = s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
		require.ErrorIs(t, err, backendpkg.ErrInvalidKeyType)
		require.ErrorContains(t, err, "RSA")
		require.Same(t, old, issuer.stored, "the CA keeps the certificate")
		require.Same(t, old, service.cert, "the backend keeps the certificate")
	})
}
