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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// adoptingBackend is a backend over a remote key service: it can write the
// lost record of a key back.
type adoptingBackend struct {
	minimalBackend
	key     *ecdsa.PrivateKey // the key the service holds
	record  bool              // whether AdoptKey wrote the record
	adopted []*types.KeyAttributes
	err     error
}

func (b *adoptingBackend) GetKey(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	if !b.record {
		return nil, backendpkg.ErrKeyNotFound
	}
	return b.key, nil
}

func (b *adoptingBackend) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	return b.key, nil
}

func (b *adoptingBackend) AdoptKey(_ context.Context, attrs *types.KeyAttributes) error {
	b.adopted = append(b.adopted, attrs)
	b.record = b.err == nil
	return b.err
}

// keyNamingCA keeps the attributes each certificate was asked for with.
type keyNamingCA struct {
	*mockCAWithCert
	issuedFor []*types.KeyAttributes
}

func (c *keyNamingCA) IssueCertificateWithProfile(ctx context.Context, request *ca.CertificateRequest, profile string) (*ca.IssuedCertificate, error) {
	c.issuedFor = append(c.issuedFor, request.KeyAttributes)
	return c.mockCAWithCert.IssueCertificateWithProfile(ctx, request, profile)
}

// TestEnsureTLSServerCert_AdoptsTheKey requires the server to write back the
// record of the key before it asks for its TLS certificate: after a wipe a
// remote key service still holds that key, and the certificate cannot be
// loaded without the record (go-xkms#3061). Without a record it asks for no
// certificate, and says why the lookup and the adoption failed.
func TestEnsureTLSServerCert_AdoptsTheKey(t *testing.T) {
	unreachable := errors.New("key service unreachable")
	for name, tc := range map[string]struct {
		adoptErr, want error
	}{
		"adopted":             {},
		"cannot adopt":        {adoptErr: backendpkg.ErrNotSupported, want: backendpkg.ErrKeyAlreadyExists},
		"no such remote key":  {adoptErr: backendpkg.ErrKeyNotFound, want: backendpkg.ErrKeyAlreadyExists},
		"service unreachable": {adoptErr: unreachable, want: unreachable},
	} {
		t.Run(name, func(t *testing.T) {
			key := newKey3061(t)
			cert, err := certForKey(key, &ca.SubjectAlternativeNames{})
			require.NoError(t, err)
			issuer := &keyNamingCA{
				mockCAWithCert: &mockCAWithCert{
					mockTrustedCA: mockTrustedCA{initialized: true, caCert: selfSignedCert(t)},
					issuedCert:    cert,
				},
			}
			b := &adoptingBackend{key: key, err: tc.adoptErr}
			s := newMinimalServer(t, &config.Config{
				TLS: config.TLSConfig{Enabled: true, ServerCN: "test-cn"},
				CA: &ca.MultiIdentityCAConfig{Identity: []ca.Identity{{
					Subject: ca.Subject{CommonName: "Test CA"},
					Keys: []*types.KeyConfig{{
						StoreType:    types.StoreAWSKMS,
						KeyAlgorithm: types.AlgorithmECDSA,
						ECCConfig:    &types.ECCConfig{Curve: types.CurveP384},
						Custody:      types.KeyCustodyModeExternal,
					}},
				}}},
			})
			s.ctx = t.Context()
			s.backends = map[string]xkms.Backend{string(types.StoreAWSKMS): b}

			err = s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
			require.NotEmpty(t, b.adopted)
			require.Equal(t, tlsServerKeyAttributes("test-cn"), b.adopted[0])
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.ErrorIs(t, err, backendpkg.ErrKeyAlreadyExists, "the lookup's error is kept")
				require.Len(t, b.adopted, 2, "every name the key may have is tried")
				require.Empty(t, issuer.issuedFor, "no certificate is asked for without a record")
				require.Empty(t, b.savedKeyID, "no certificate is stored for a key the server cannot load")
				return
			}
			require.NoError(t, err)
			require.Len(t, b.adopted, 1)
			require.Equal(t, b.adopted, issuer.issuedFor, "the certificate is for the adopted key")
			require.Equal(t, "test-cn", b.savedKeyID)
		})
	}
}

// errAdoptMismatch3061 is a cloud backend's refusal to adopt a key of another
// algorithm than the attributes name.
var errAdoptMismatch3061 = errors.New("the key has another algorithm")

// remoteKeyBackend is a backend over a remote key service: the key and the
// local record of it are lost and found apart from each other.
type remoteKeyBackend struct {
	minimalBackend
	key      *ecdsa.PrivateKey // the key the service holds, nil for none
	record   bool              // whether the local record of it exists
	cert     *x509.Certificate // the backend's copy of the certificate
	adoptErr error             // what AdoptKey fails with
	signErr  error             // what Signer fails with
	getErr   error             // what GetKey fails with

	missed       func() // runs once after Signer finds no key
	createErr    error  // what GenerateECDSA fails with
	silentCreate bool   // GenerateECDSA does not say that the key was there

	created []types.KeyAttributes // what GenerateECDSA was asked for
}

// GenerateECDSA makes the key and its record. A key that is there already is
// left alone, and has no record of this deployment for it.
func (b *remoteKeyBackend) GenerateECDSA(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.created = append(b.created, *attrs)
	if errors.Is(b.signErr, backenderr.ErrKeyDestroyed) {
		b.key, b.getErr, b.signErr = nil, nil, nil
	}
	switch {
	case b.createErr != nil:
		return nil, b.createErr
	case b.key != nil && b.silentCreate:
		return nil, nil
	case b.key != nil:
		return nil, backendpkg.ErrKeyAlreadyExists
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	b.key, b.record = key, true
	return key, nil
}

func (b *remoteKeyBackend) GetCert(context.Context, string) (*x509.Certificate, error) {
	if b.cert == nil {
		return nil, xkms.ErrCertNotFound
	}
	return b.cert, nil
}

func (b *remoteKeyBackend) SaveCert(_ context.Context, _ string, cert *x509.Certificate) error {
	b.cert = cert
	return nil
}

func (b *remoteKeyBackend) DeleteCert(context.Context, string) error {
	b.cert = nil
	return nil
}

func (b *remoteKeyBackend) GetKey(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	if b.getErr != nil {
		return nil, b.getErr
	}
	if !b.record {
		return nil, backendpkg.ErrKeyNotFound
	}
	return b.key, nil
}

func (b *remoteKeyBackend) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	if b.signErr != nil {
		return nil, b.signErr
	}
	if b.key == nil {
		if missed := b.missed; missed != nil {
			b.missed = nil
			missed()
		}
		return nil, backendpkg.ErrKeyNotFound
	}
	return b.key, nil
}

func (b *remoteKeyBackend) AdoptKey(_ context.Context, attrs *types.KeyAttributes) error {
	if b.adoptErr != nil {
		return b.adoptErr
	}
	if b.record {
		return nil
	}
	if b.key == nil {
		return backendpkg.ErrKeyNotFound
	}
	if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != b.key.Curve {
		return errAdoptMismatch3061
	}
	b.record = true
	return nil
}

// remoteKeyCA issues for the key its backend's service holds, refuses a
// second certificate for the name, and loads a certificate only through the
// record of its key, as ca.CA does.
type remoteKeyCA struct {
	mockTrustedCA
	backend *remoteKeyBackend
	stored  *x509.Certificate // the CA certStore's copy
	loadErr error
}

func (c *remoteKeyCA) CertStore() certstore.CertStore { return remoteKeyCertStore{ca: c} }

func (c *remoteKeyCA) CACertificate() (*x509.Certificate, error) { return c.caCert, nil }

func (c *remoteKeyCA) TLSCertificate(context.Context, *types.KeyAttributes) (tls.Certificate, error) {
	if c.loadErr != nil {
		return tls.Certificate{}, c.loadErr
	}
	if c.backend.signErr != nil {
		return tls.Certificate{}, c.backend.signErr
	}
	if !c.backend.record || c.backend.cert == nil {
		return tls.Certificate{}, errors.New("no record of the key, or no certificate")
	}
	return tls.Certificate{Certificate: [][]byte{c.backend.cert.Raw}, PrivateKey: c.backend.key}, nil
}

func (c *remoteKeyCA) IssueCertificateWithProfile(_ context.Context, request *ca.CertificateRequest, _ string) (*ca.IssuedCertificate, error) {
	if c.stored != nil {
		return nil, ca.ErrCertificateAlreadyExists
	}
	if c.backend.key == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		c.backend.key, c.backend.record = key, true
	}
	cert, err := certForKey(c.backend.key, request.SANS)
	if err != nil {
		return nil, err
	}
	request.KeyAttributes = tlsKeyAttrs3061()
	c.stored = cert
	return &ca.IssuedCertificate{Certificate: cert}, nil
}

// remoteKeyCertStore is the certStore of a remoteKeyCA.
type remoteKeyCertStore struct {
	certstore.CertStore
	ca *remoteKeyCA
}

func (r remoteKeyCertStore) GetCertificate(string) (*x509.Certificate, error) {
	if r.ca.stored == nil {
		return nil, certstore.ErrCertNotFound
	}
	return r.ca.stored, nil
}

func (r remoteKeyCertStore) DeleteCertificate(string) error {
	r.ca.stored = nil
	return nil
}

func tlsKeyAttrs3061() *types.KeyAttributes {
	return &types.KeyAttributes{CN: "test-cn", StoreType: types.StoreAWSKMS, KeyType: types.KeyTypeTLS}
}

// certForKey returns a certificate for key that presents sans and is valid now.
func certForKey(key *ecdsa.PrivateKey, sans *ca.SubjectAlternativeNames) (*x509.Certificate, error) {
	return certForKeyUntil(key, sans, time.Now().Add(time.Hour))
}

// certForKeyUntil is certForKey for a certificate of one day that ends at
// notAfter.
func certForKeyUntil(key *ecdsa.PrivateKey, sans *ca.SubjectAlternativeNames, notAfter time.Time) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test-cn"},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
		DNSNames:     sans.DNS,
	}
	for _, ip := range sans.IPs {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// newRemoteKeyServer returns a server and its CA over a remote key service
// that still holds the TLS server key of a wiped deployment.
func newRemoteKeyServer(t *testing.T) (*Server, *remoteKeyCA) {
	t.Helper()
	b := &remoteKeyBackend{key: newKey3061(t)}
	s := newMinimalServer(t, &config.Config{
		TLS: config.TLSConfig{Enabled: true, ServerCN: "test-cn"},
		CA: &ca.MultiIdentityCAConfig{Identity: []ca.Identity{{
			Subject: ca.Subject{CommonName: "Test CA"},
			Keys: []*types.KeyConfig{{
				KeyAlgorithm: types.AlgorithmECDSA,
				StoreType:    types.StoreAWSKMS,
				Custody:      types.KeyCustodyModeExternal,
			}},
		}}},
	})
	s.ctx = t.Context()
	s.backends = map[string]xkms.Backend{string(types.StoreAWSKMS): b}
	return s, &remoteKeyCA{
		mockTrustedCA: mockTrustedCA{initialized: true, caCert: selfSignedCert(t)},
		backend:       b,
	}
}

func newKey3061(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// storedCert3061 returns a certificate for key with the names s wants.
func storedCert3061(t *testing.T, s *Server, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	dns, ips := s.serverCertSANs("test-cn", false)
	sans := &ca.SubjectAlternativeNames{DNS: dns}
	for _, ip := range ips {
		sans.IPs = append(sans.IPs, ip.String())
	}
	cert, err := certForKey(key, sans)
	require.NoError(t, err)
	return cert
}

// requireServes requires the certificate the CA holds to load with its key,
// which is what the listener needs to leave its bootstrap certificate.
func requireServes(t *testing.T, issuer *remoteKeyCA) {
	t.Helper()
	served, err := issuer.TLSCertificate(t.Context(), tlsKeyAttrs3061())
	require.NoError(t, err)
	require.NotNil(t, issuer.stored)
	require.Equal(t, issuer.stored.Raw, served.Certificate[0])
	require.True(t, issuer.backend.key.PublicKey.Equal(issuer.stored.PublicKey), "the certificate is for the key it is served with")
}

// TestEnsureTLSServerCert_AdoptionInterrupted requires the start after one
// that could not adopt the key to issue the certificate and serve it, and the
// one that failed to issue none.
func TestEnsureTLSServerCert_AdoptionInterrupted(t *testing.T) {
	s, issuer := newRemoteKeyServer(t)
	down := errors.New("key service unreachable")
	issuer.backend.adoptErr = down

	err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
	var op *ErrTLSCertOp
	require.ErrorAs(t, err, &op)
	require.ErrorIs(t, err, down)
	require.Nil(t, issuer.stored, "no certificate is issued for a key without a record")
	require.Nil(t, issuer.backend.cert)

	issuer.backend.adoptErr = nil
	require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
	requireServes(t, issuer)
}

// TestEnsureTLSServerCert_StoredCertificateWithoutItsKey starts with a stored
// certificate the server cannot serve: its key has no record, is gone, or is
// another one.
func TestEnsureTLSServerCert_StoredCertificateWithoutItsKey(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, issuer *remoteKeyCA)
		kept    bool
	}{
		"no record of the key": {
			prepare: func(*testing.T, *remoteKeyCA) {},
			kept:    true,
		},
		"no key": {
			prepare: func(_ *testing.T, issuer *remoteKeyCA) { issuer.backend.key = nil },
		},
		"another key without a record": {
			prepare: func(t *testing.T, issuer *remoteKeyCA) { issuer.backend.key = newKey3061(t) },
		},
		"another key with a record": {
			prepare: func(t *testing.T, issuer *remoteKeyCA) {
				issuer.backend.key, issuer.backend.record = newKey3061(t), true
				issuer.backend.cert = issuer.stored
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			stored := storedCert3061(t, s, issuer.backend.key)
			issuer.stored = stored
			tc.prepare(t, issuer)

			require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
			requireServes(t, issuer)
			require.Equal(t, tc.kept, stored.Equal(issuer.stored), "whether the stored certificate is kept")
		})
	}
}

// TestEnsureTLSServerCert_AdoptsOperatorKey requires the stored certificate
// of a key an operator made, with the algorithm of the CA's key, to be served
// again after the record of that key is lost. A key of an algorithm the
// configuration does not name is not taken over, and its certificate is kept.
func TestEnsureTLSServerCert_AdoptsOperatorKey(t *testing.T) {
	for name, tc := range map[string]struct {
		caKey types.KeyConfig
		want  error // nil when the certificate is served
	}{
		"algorithm of the CA key": {caKey: types.KeyConfig{
			KeyAlgorithm: types.AlgorithmECDSA,
			ECCConfig:    &types.ECCConfig{Curve: types.CurveP384},
		}},
		"another algorithm": {
			caKey: types.KeyConfig{KeyAlgorithm: types.AlgorithmECDSA},
			want:  errAdoptMismatch3061,
		},
		"unusable CA key configuration": {
			caKey: types.KeyConfig{KeyAlgorithm: "no-such-algorithm"},
			want:  types.ErrUnknownKeyAlgorithm,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			tc.caKey.StoreType = types.StoreAWSKMS
			tc.caKey.Custody = types.KeyCustodyModeExternal
			s.config.CA.Identity[0].Keys[0] = &tc.caKey
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			require.NoError(t, err)
			issuer.backend.key = key
			stored := storedCert3061(t, s, key)
			issuer.stored = stored

			err = s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
			require.Same(t, stored, issuer.stored, "the certificate is kept")
			require.Same(t, key, issuer.backend.key, "the key is kept")
			if tc.want == nil {
				require.NoError(t, err)
				requireServes(t, issuer)
				return
			}
			var op *ErrTLSCertOp
			require.ErrorAs(t, err, &op)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// TestEnsureTLSServerCert_Custody requires the server to take over a key it
// has no record of only when the CA identity is in external custody, and to
// refuse it otherwise before a certificate is published for it.
func TestEnsureTLSServerCert_Custody(t *testing.T) {
	for _, custody := range []types.KeyCustodyMode{"", types.KeyCustodyModeLocal, types.KeyCustodyModeExternal} {
		for _, stored := range []bool{false, true} {
			t.Run(fmt.Sprintf("custody %q, certificate stored %t", custody, stored), func(t *testing.T) {
				s, issuer := newRemoteKeyServer(t)
				s.config.CA.Identity[0].Keys[0].Custody = custody
				if stored {
					issuer.stored = storedCert3061(t, s, issuer.backend.key)
				}
				before := issuer.stored

				err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
				if custody.IsExternal() {
					require.NoError(t, err)
					requireServes(t, issuer)
					return
				}
				var op *ErrTLSCertOp
				require.ErrorAs(t, err, &op)
				require.ErrorIs(t, err, backendpkg.ErrKeyAlreadyExists)
				require.ErrorContains(t, err, `"test-cn"`)
				require.ErrorContains(t, err, "custody: external")
				require.Same(t, before, issuer.stored, "no certificate is published")
				require.False(t, issuer.backend.record, "the key is not taken over")
			})
		}
	}
}

// TestEnsureTLSServerCert_LocalCustodyOwnKey requires a deployment in local
// custody to issue for a new key of its own, to start again with it, and to
// report a key service it cannot ask.
func TestEnsureTLSServerCert_LocalCustodyOwnKey(t *testing.T) {
	s, issuer := newRemoteKeyServer(t)
	s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
	issuer.backend.key = nil
	issuer.backend.signErr = errors.New("key service unreachable")

	require.ErrorIs(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS), issuer.backend.signErr)
	require.Nil(t, issuer.stored)

	issuer.backend.signErr = nil
	for range 2 {
		require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
		requireServes(t, issuer)
	}
}

// TestEnsureTLSServerCert_KeyMadeMeanwhile requires a key another party makes
// after the server found none to be used only when this deployment has a
// record of it, as it has of a key another node of its cluster makes.
func TestEnsureTLSServerCert_KeyMadeMeanwhile(t *testing.T) {
	throttled := errors.New("key service throttled")
	for name, tc := range map[string]struct {
		record, silent bool
		want           error // nil when the certificate is issued
	}{
		"another deployment's, creation refused":      {want: backendpkg.ErrKeyAlreadyExists},
		"another deployment's, creation says nothing": {silent: true, want: backendpkg.ErrKeyAlreadyExists},
		"another node's of this deployment":           {record: true},
	} {
		t.Run(name, func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
			made := newKey3061(t)
			b := issuer.backend
			b.key, b.silentCreate = nil, tc.silent
			b.missed = func() { b.key, b.record = made, tc.record }

			err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
			require.Same(t, made, b.key, "the key is not replaced")
			if tc.want == nil {
				require.NoError(t, err)
				requireServes(t, issuer)
				return
			}
			var op *ErrTLSCertOp
			require.ErrorAs(t, err, &op)
			require.ErrorIs(t, err, tc.want)
			require.ErrorContains(t, err, "custody: external")
			require.Nil(t, issuer.stored, "no certificate is published")
			require.False(t, b.record, "the key is not taken over")
		})
	}

	t.Run("creation fails", func(t *testing.T) {
		s, issuer := newRemoteKeyServer(t)
		s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
		issuer.backend.key, issuer.backend.createErr = nil, throttled

		err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
		var op *ErrTLSCertOp
		require.ErrorAs(t, err, &op)
		require.ErrorIs(t, err, throttled)
		require.Nil(t, issuer.stored, "no certificate is published")
	})
}

// TestEnsureTLSServerCert_KeyOutOfReach requires a certificate whose key has
// a record to survive a start that cannot load the key.
func TestEnsureTLSServerCert_KeyOutOfReach(t *testing.T) {
	s, issuer := newRemoteKeyServer(t)
	stored := storedCert3061(t, s, issuer.backend.key)
	issuer.stored = stored
	issuer.backend.record = true
	issuer.loadErr = errors.New("key service unreachable")

	err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
	var op *ErrTLSCertOp
	require.ErrorAs(t, err, &op)
	require.ErrorIs(t, err, issuer.loadErr)
	require.Equal(t, stored.Raw, issuer.stored.Raw)
}
