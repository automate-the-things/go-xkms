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

package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const publisherName = "pkg.example.com"

// publisherSubject is the subject of a conforming publisher request.
var publisherSubject = pkix.Name{CommonName: publisherName}

func TestPublisher_SignsConformingCSR(t *testing.T) {
	c := setupTestCA(t)
	attrs, signer := boundSoftwareKey(t, c, "publisher-conforming")
	csr := codeSigningCSR(t, signer, &x509.CertificateRequest{
		Subject:  publisherSubject,
		DNSNames: []string{publisherName},
		ExtraExtensions: []pkix.Extension{
			requestedExtension(t, oidKeyUsageExt, digitalSignatureOnly),
			requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{oidKPCodeSigning}),
		},
	})

	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{
		TenantID: testTenant, BoundKey: attrs, resolvedProfile: NewPublisherProfile(),
	})
	require.NoError(t, err)

	assert.Equal(t, publisherName, cert.Subject.CommonName)
	assert.Equal(t, []string{publisherName}, cert.DNSNames)
	assert.Empty(t, cert.EmailAddresses)
	assert.Empty(t, cert.IPAddresses)
	assert.Empty(t, cert.URIs)
	requireTenant(t, cert, testTenant)
	assert.Equal(t, x509.KeyUsageDigitalSignature, cert.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, cert.ExtKeyUsage)
	assert.False(t, cert.IsCA)
	assert.Equal(t, codeSigningDefaultLifetime, cert.NotAfter.Sub(cert.NotBefore))
}

func TestPublisher_IsBuiltIn(t *testing.T) {
	profile, err := NewDefaultProfileRegistry().Get(ProfileNamePublisher)
	require.NoError(t, err)
	assert.Equal(t, ProfileNamePublisher, profile.Name())
}

func TestPublisher_Refusals(t *testing.T) {
	c := setupTestCA(t)
	attrs, key := boundSoftwareKey(t, c, "publisher-refusals")
	tests := []struct {
		name string
		csr  *x509.CertificateRequest
		opts SignOptions
		want error
	}{
		{
			name: "no DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject},
			want: ErrPublisherName,
		},
		{
			name: "DNS name is not the common name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{"other.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "two DNS names",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName, "other.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "an email address beside the DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, EmailAddresses: []string{"a@example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "an IP address beside the DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}},
			want: ErrPublisherName,
		},
		{
			name: "a URI beside the DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, URIs: []*url.URL{{Scheme: "spiffe", Host: "t", Path: "/x"}}},
			want: ErrPublisherName,
		},
		{
			name: "an otherName the parsed CSR drops",
			csr: &x509.CertificateRequest{Subject: publisherSubject, ExtraExtensions: []pkix.Extension{{
				Id: oidSubjectAltNameExt,
				Value: publisherDER(t, []asn1.RawValue{
					{Class: asn1.ClassContextSpecific, Tag: generalNameTagDNS, Bytes: []byte(publisherName)},
					{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: publisherDER(t, asn1.ObjectIdentifier{1, 2, 3})},
				}),
			}}},
			want: ErrPublisherName,
		},
		{
			name: "wildcard name",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: "*.example.com"}, DNSNames: []string{"*.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "upper-case name",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Pkg.example.com"}, DNSNames: []string{"Pkg.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "subject carries an organization",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: publisherName, Organization: []string{"Example"}}, DNSNames: []string{publisherName}},
			want: ErrSubjectNotCommonNameOnly,
		},
		{
			name: "CSR requests a CA certificate",
			csr: &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, ExtraExtensions: []pkix.Extension{
				requestedExtension(t, oidBasicConstraintsExt, struct{ IsCA bool }{true}),
			}},
			want: ErrCARequestNotPermitted,
		},
		{
			name: "CSR requests serverAuth",
			csr: &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, ExtraExtensions: []pkix.Extension{
				requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}}),
			}},
			want: ErrExtKeyUsageNotPermitted,
		},
		{
			name: "lifetime above the bound",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{Validity: codeSigningMaxLifetime + time.Hour},
			want: ErrValidityExceedsProfile,
		},
		{
			name: "caller adds a DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{SANS: &SubjectAlternativeNames{DNS: []string{"other.example.com"}}},
			want: ErrPublisherName,
		},
		{
			name: "caller adds serverAuth beside codeSigning",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{ExtraExtensions: []pkix.Extension{requestedExtension(t, oidExtKeyUsageExt,
				[]asn1.ObjectIdentifier{oidKPCodeSigning, {1, 3, 6, 1, 5, 5, 7, 3, 1}})}},
			want: ErrProfileExtensionOverride,
		},
		{
			name: "caller overrides key usage",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{ExtraExtensions: []pkix.Extension{requestedExtension(t, oidKeyUsageExt, digitalSignatureOnly)}},
			want: ErrProfileExtensionOverride,
		},
		{
			name: "caller overrides basic constraints",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{ExtraExtensions: []pkix.Extension{requestedExtension(t, oidBasicConstraintsExt, struct{ IsCA bool }{true})}},
			want: ErrProfileExtensionOverride,
		},
		{
			name: "caller adds a URI",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{SANS: &SubjectAlternativeNames{URIs: []string{"spiffe://t/x"}}},
			want: ErrPublisherName,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := tt.opts
			opts.TenantID = testTenant
			// The profile is applied as an issuance path holding the
			// dns-01 proof would apply it: what refuses each request is
			// the profile's own rule.
			opts.resolvedProfile = NewPublisherProfile()
			opts.BoundKey = attrs
			_, err := c.SignCSR(context.Background(), codeSigningCSR(t, key, tt.csr), &opts)
			require.ErrorIs(t, err, tt.want)
		})
	}
}

func TestPublisher_RefusesUndecodableSubjectAltName(t *testing.T) {
	profile := NewPublisherProfile().(CSRValidator)
	err := profile.ValidateCSR(&x509.CertificateRequest{
		Subject:    publisherSubject,
		DNSNames:   []string{publisherName},
		Extensions: []pkix.Extension{{Id: oidSubjectAltNameExt, Value: []byte{0xFF}}},
	})
	require.ErrorIs(t, err, ErrPublisherName)
}

func TestPublisher_TemplateRefusesEncodedSubjectAltName(t *testing.T) {
	profile := NewPublisherProfile().(TemplateValidator)
	err := profile.ValidateTemplate(&x509.Certificate{
		Subject:         pkix.Name{CommonName: publisherName, OrganizationalUnit: []string{testTenant}},
		DNSNames:        []string{publisherName},
		ExtraExtensions: []pkix.Extension{{Id: oidSubjectAltNameExt, Value: []byte{0x30, 0x00}}},
	})
	require.ErrorIs(t, err, ErrPublisherName)
}

func TestPublisher_BoundKey(t *testing.T) {
	c := setupTestCA(t)
	attrs, signer := boundSoftwareKey(t, c, "publisher-key")
	template := &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}}

	cert, err := c.SignCSR(context.Background(), codeSigningCSR(t, signer, template),
		&SignOptions{TenantID: testTenant, BoundKey: attrs, resolvedProfile: NewPublisherProfile()})
	require.NoError(t, err)
	want, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	assert.Equal(t, want, cert.RawSubjectPublicKeyInfo)

	_, err = c.SignCSR(context.Background(), codeSigningCSR(t, newECKey(t, elliptic.P256()), template),
		&SignOptions{TenantID: testTenant, BoundKey: attrs, resolvedProfile: NewPublisherProfile()})
	require.ErrorIs(t, err, ErrBoundKeyMismatch)
}

// TestPublisher_ReservedForDNS01Proof: no generic issuance path reaches the
// publisher profile, whatever the caller supplies: every path refuses it by
// its name, whatever the case, and by an alias resolving to it, a bound key
// of a KMS store certifying a CSR that names the one name included (review
// finding 1 of go-xkms#3629: no caller-supplied name is proof of dns-01).
// SignPublisherCSR, the one entry that signs under it, issues the same
// request.
func TestPublisher_ReservedForDNS01Proof(t *testing.T) {
	c := setupTestCA(t)
	require.NoError(t, c.Profiles().Register("pub-alias", NewPublisherProfile()))
	attrs, signer := tenantSoftwareKey(t, c, "publisher-reserved")
	c.keyStore = &statedKeyStore{Backend: c.keyStore, state: statedIn(types.StorePKCS11)}
	template := &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}}
	csr := codeSigningCSR(t, signer, template)
	ctx := context.Background()

	for _, name := range []string{ProfileNamePublisher, " Publisher ", "pub-alias"} {
		t.Run("generic "+name, func(t *testing.T) {
			cert, err := c.SignCSR(ctx, csr, &SignOptions{TenantID: testTenant, Profile: name, BoundKey: attrs})
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
			assert.Nil(t, cert)

			cert, err = c.SignCSRRaw(ctx, csr, name, 0, testTenant)
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
			assert.Nil(t, cert)

			issued, err := c.IssueCertificateWithProfile(ctx, &CertificateRequest{
				TenantID: testTenant,
				Subject:  Subject{CommonName: publisherName},
				Valid:    365,
				KeyAttributes: &types.KeyAttributes{
					CN: "publisher-generated", StoreType: types.StoreSoftware, KeyType: types.KeyTypeTLS,
					KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
				},
			}, name)
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
			assert.Nil(t, issued)

			_, err = c.ProfileExtKeyUsage(name)
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
		})
	}

	t.Run("control: SignPublisherCSR issues the request", func(t *testing.T) {
		cert, err := c.SignPublisherCSR(ctx, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs})
		require.NoError(t, err)
		assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, cert.ExtKeyUsage)
	})
}

// tenantSoftwareKey generates an ECDSA P-256 key of testTenant in c's
// software keystore.
func tenantSoftwareKey(t *testing.T, c *CA, cn string) (*types.KeyAttributes, crypto.Signer) {
	t.Helper()
	ctx := context.Background()
	attrs := &types.KeyAttributes{
		CN: cn, TenantID: testTenant, StoreType: types.StoreSoftware, KeyType: types.KeyTypeSigning,
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err := c.keyStore.GenerateECDSA(ctx, attrs)
	require.NoError(t, err)
	signer, err := c.keyStore.Signer(ctx, attrs)
	require.NoError(t, err)
	return attrs, signer
}

// statedKeyStore is a keystore whose signers carry a backend's statement of
// the store that holds the key, as the KMS backends' signers do. state makes
// the signer from the wrapped backend's own; signErr, when set, fails Signer.
type statedKeyStore struct {
	xkms.Backend
	state   func(crypto.Signer) crypto.Signer
	signErr error
}

func (k *statedKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if k.signErr != nil {
		return nil, k.signErr
	}
	// The wrapped software backend opens the entries ListKeys relabels.
	opened := *attrs
	if opened.StoreType == types.StorePKCS11 {
		opened.StoreType = types.StoreSoftware
	}
	signer, err := k.Backend.Signer(ctx, &opened)
	if err != nil {
		return nil, err
	}
	return k.state(signer), nil
}

// ListKeys lists the wrapped backend's keys, with the owners it records, as
// keys of the KMS store the signers state.
func (k *statedKeyStore) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := k.Backend.ListKeys(ctx)
	for _, key := range keys {
		key.StoreType = types.StorePKCS11
	}
	return keys, err
}

// unscopedKeyStore is a statedKeyStore that opens a key by its name alone,
// whatever tenant asks, as a backend without tenant scopes does. Its listing
// names owner as the tenant of every key; listErr, when set, fails it.
type unscopedKeyStore struct {
	*statedKeyStore
	held    *types.KeyAttributes
	owner   string
	listErr error
}

func (k *unscopedKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	held := *k.held
	held.CN = attrs.CN
	return k.statedKeyStore.Signer(ctx, &held)
}

func (k *unscopedKeyStore) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	held := *k.held
	held.CN = attrs.CN
	return k.statedKeyStore.GetKey(ctx, &held)
}

func (k *unscopedKeyStore) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if k.listErr != nil {
		return nil, k.listErr
	}
	keys, err := k.statedKeyStore.ListKeys(ctx)
	for _, key := range keys {
		key.TenantID = k.owner
	}
	return keys, err
}

// TestSignPublisherCSR_KeyOwnerIsTheBackends: the tenant of the bound key is
// the one the backend's listing records. A backend that opens the same key
// for every tenant gets a certificate only for the owner it records, and one
// that records none gets none for a tenant.
func TestSignPublisherCSR_KeyOwnerIsTheBackends(t *testing.T) {
	const otherTenant = "tenant-other"
	c := setupTestCA(t)
	software := c.keyStore
	attrs, key := tenantSoftwareKey(t, c, "publisher-owner")
	csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
	errList := errors.New("listing is down")

	tests := []struct {
		name    string
		owner   string
		listErr error
		tenant  string
		want    error
	}{
		{name: "the owner", owner: testTenant, tenant: testTenant},
		{name: "another tenant", owner: testTenant, tenant: otherTenant, want: ErrBoundKeyNotFound},
		{name: "the system tenant for a tenant's key", owner: testTenant, tenant: "system", want: ErrBoundKeyNotFound},
		{name: "a tenant for a key without a tenant", tenant: testTenant, want: ErrBoundKeyNotFound},
		{name: "the system tenant for a key without a tenant", tenant: "system"},
		{name: "a listing that fails", listErr: errList, tenant: testTenant, want: errList},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c.keyStore = &unscopedKeyStore{
				statedKeyStore: &statedKeyStore{Backend: software, state: statedIn(types.StorePKCS11)},
				held:           attrs, owner: tt.owner, listErr: tt.listErr,
			}
			// The caller claims the key for the tenant it asks for.
			claimed := *attrs
			claimed.TenantID = tt.tenant
			cert, err := c.SignPublisherCSR(context.Background(), csr, &SignOptions{TenantID: tt.tenant, BoundKey: &claimed})
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
				assert.Nil(t, cert)
				return
			}
			require.NoError(t, err)
			requireTenant(t, cert, tt.tenant)
		})
	}
}

// TestSignPublisherCSR_ReplacesNoCertificateOfTheName: the DNS name of a
// publisher certificate may already name a server's certificate, or the
// issuer itself. Both stay stored, and the publisher certificate, which is
// never stored by name, is revoked by its serial number alone.
// slotKeyStore is a statedKeyStore that opens slotKey for attributes that name
// a PIV slot, whatever name they carry, as the pkcs11 backend does. listErr,
// when set, fails the opening of a listed entry, which names no slot.
type slotKeyStore struct {
	*statedKeyStore
	slotKey crypto.Signer
	listErr error
}

func (k *slotKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if attrs.PIVSlot != "" {
		return k.state(k.slotKey), nil
	}
	if k.listErr != nil {
		return nil, k.listErr
	}
	return k.statedKeyStore.Signer(ctx, attrs)
}

// TestSignPublisherCSR_ListedKeyIsTheSigner: a listing entry whose name, store,
// algorithm and tenant fit is no evidence for another key that the caller's
// attributes open.
func TestSignPublisherCSR_ListedKeyIsTheSigner(t *testing.T) {
	c := setupTestCA(t)
	software := c.keyStore
	attrs, listed := tenantSoftwareKey(t, c, "publisher-listed")
	other := newECKey(t, elliptic.P256())
	errOpen := errors.New("listed key does not open")

	for _, tt := range []struct {
		name    string
		slotKey crypto.Signer
		listErr error
		want    error
	}{
		{name: "the slot holds the listed key", slotKey: listed},
		{name: "the slot holds another key", slotKey: other, want: ErrPublisherKeyResidency},
		{name: "the listed key is gone", slotKey: listed, listErr: backendpkg.ErrKeyNotFound, want: ErrPublisherKeyResidency},
		{name: "the listed key does not open", slotKey: listed, listErr: errOpen, want: errOpen},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c.keyStore = &slotKeyStore{
				statedKeyStore: &statedKeyStore{Backend: software, state: statedIn(types.StorePKCS11)},
				slotKey:        tt.slotKey, listErr: tt.listErr,
			}
			bound := *attrs
			bound.PIVSlot = "9c"
			csr := codeSigningCSR(t, tt.slotKey, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
			cert, err := c.SignPublisherCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, BoundKey: &bound})
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
				assert.Nil(t, cert)
				return
			}
			require.NoError(t, err)
			assert.True(t, listed.Public().(*ecdsa.PublicKey).Equal(cert.PublicKey))
		})
	}
}

func TestSignPublisherCSR_ReplacesNoCertificateOfTheName(t *testing.T) {
	ctx := context.Background()
	const issuerName = "ca.example.com"
	c := setupTestCAWith(t, func(cfg *MultiIdentityCAConfig) {
		cfg.Identity[0].Subject.CommonName = issuerName
	})
	attrs, key := tenantSoftwareKey(t, c, "publisher-namesake")
	c.keyStore = &statedKeyStore{Backend: c.keyStore, state: statedIn(types.StorePKCS11)}

	server, err := c.SignCSR(ctx, codeSigningCSR(t, newECKey(t, elliptic.P256()), &x509.CertificateRequest{
		Subject: publisherSubject, DNSNames: []string{publisherName},
	}), &SignOptions{TenantID: testTenant})
	require.NoError(t, err)
	issuer, err := c.CACertificate()
	require.NoError(t, err)

	for name, namesake := range map[string]*x509.Certificate{publisherName: server, issuerName: issuer} {
		t.Run(name, func(t *testing.T) {
			before, err := c.certStore.GetCertificate(name)
			require.NoError(t, err)
			require.True(t, before.Equal(namesake), "the namesake is stored under the name")

			csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}})
			cert, err := c.SignPublisherCSR(ctx, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs})
			require.NoError(t, err)
			after, err := c.certStore.GetCertificate(name)
			require.NoError(t, err)
			assert.True(t, after.Equal(namesake), "the namesake is still stored under the name")

			tenant, err := c.CertificateTenant(ctx, cert.SerialNumber)
			require.NoError(t, err)
			assert.Equal(t, testTenant, tenant)
			require.NoError(t, c.Revoke(ctx, cert.SerialNumber, 1))
			revoked, err := c.IsRevoked(cert.SerialNumber)
			require.NoError(t, err)
			assert.True(t, revoked)
			revoked, err = c.IsRevoked(namesake.SerialNumber)
			require.NoError(t, err)
			assert.False(t, revoked, "the namesake is not revoked")
		})
	}
}

// cloudKeyStore is a statedKeyStore that answers GetKey with no key and no
// error, as a cloud backend does. opened, when set, runs after each Signer
// call with the number of calls so far.
type cloudKeyStore struct {
	*statedKeyStore
	calls  int
	opened func(calls int)
}

func (k *cloudKeyStore) GetKey(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, nil
}

func (k *cloudKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	signer, err := k.statedKeyStore.Signer(ctx, attrs)
	k.calls++
	if k.opened != nil {
		k.opened(k.calls)
	}
	return signer, err
}

// TestSignPublisherCSR_CloudKey: a key whose backend answers GetKey with nil
// is certified, and one replaced under its name after the first check is not.
func TestSignPublisherCSR_CloudKey(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*CA, *cloudKeyStore, []byte, *SignOptions, func()) {
		c := setupTestCA(t)
		software := c.keyStore
		attrs, key := tenantSoftwareKey(t, c, "publisher-cloud")
		csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
		cloud := &cloudKeyStore{statedKeyStore: &statedKeyStore{Backend: software, state: statedIn(types.StorePKCS11)}}
		c.keyStore = cloud
		replace := func() {
			assert.NoError(t, software.DeleteKey(ctx, attrs))
			_, err := software.GenerateECDSA(ctx, attrs)
			assert.NoError(t, err)
		}
		return c, cloud, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs}, replace
	}

	t.Run("issued", func(t *testing.T) {
		c, _, csr, opts, _ := setup(t)
		cert, err := c.SignPublisherCSR(ctx, csr, opts)
		require.NoError(t, err)
		assert.Equal(t, publisherName, cert.Subject.CommonName)
	})

	t.Run("replaced before the listed key is opened", func(t *testing.T) {
		c, cloud, csr, opts, replace := setup(t)
		cloud.opened = func(calls int) {
			if calls == 1 {
				replace()
			}
		}
		cert, err := c.SignPublisherCSR(ctx, csr, opts)
		require.ErrorIs(t, err, ErrPublisherKeyResidency)
		assert.Nil(t, cert)
	})

	// The first check opens the key twice: as the caller names it and as its
	// owner lists it.
	t.Run("replaced after the first check", func(t *testing.T) {
		c, cloud, csr, opts, replace := setup(t)
		cloud.opened = func(calls int) {
			if calls == 2 {
				replace()
			}
		}
		cert, err := c.SignPublisherCSR(ctx, csr, opts)
		require.ErrorIs(t, err, ErrBoundKeyMismatch)
		assert.Nil(t, cert)
	})

	t.Run("not opened before the key's lock is held", func(t *testing.T) {
		c, cloud, csr, opts, _ := setup(t)
		_, unlock, err := c.issuanceGuard().lock(ctx, keyLockKey(opts.BoundKey.CN))
		require.NoError(t, err)
		defer unlock()
		waiting, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		_, err = c.SignPublisherCSR(waiting, csr, opts)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Zero(t, cloud.calls, "the key is checked only under its lock")
	})
}

// signingHook is an issuer's signer that runs signing once a signature is
// made, before it is handed over.
type signingHook struct {
	crypto.Signer
	signing func()
}

func (s signingHook) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	signature, err := s.Signer.Sign(random, digest, opts)
	s.signing()
	return signature, err
}

// TestBoundKeyReplacedWhileSigning: a bound key that is replaced or deleted
// while the issuer signs gets no certificate, and nothing records one.
func TestBoundKeyReplacedWhileSigning(t *testing.T) {
	ctx := context.Background()
	issue := map[string]func(*CA, []byte, *SignOptions) (*x509.Certificate, error){
		"publisher certificate": func(c *CA, csr []byte, opts *SignOptions) (*x509.Certificate, error) {
			return c.SignPublisherCSR(ctx, csr, opts)
		},
		"any other certificate": func(c *CA, csr []byte, opts *SignOptions) (*x509.Certificate, error) {
			return c.SignCSR(ctx, csr, opts)
		},
	}
	changes := map[string]struct {
		change func(t *testing.T, keys xkms.Backend, attrs *types.KeyAttributes)
		want   error
	}{
		"untouched": {change: func(*testing.T, xkms.Backend, *types.KeyAttributes) {}},
		"replaced": {
			change: func(t *testing.T, keys xkms.Backend, attrs *types.KeyAttributes) {
				assert.NoError(t, keys.DeleteKey(ctx, attrs))
				_, err := keys.GenerateECDSA(ctx, attrs)
				assert.NoError(t, err)
			},
			want: ErrBoundKeyMismatch,
		},
		"deleted": {
			change: func(t *testing.T, keys xkms.Backend, attrs *types.KeyAttributes) {
				assert.NoError(t, keys.DeleteKey(ctx, attrs))
			},
			want: ErrBoundKeyNotFound,
		},
	}
	for path, sign := range issue {
		for name, tc := range changes {
			t.Run(path+"/"+name, func(t *testing.T) {
				c := setupTestCA(t)
				keys := c.keyStore
				attrs, key := tenantSoftwareKey(t, c, "publisher-signing")
				csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
				c.keyStore = &statedKeyStore{Backend: keys, state: statedIn(types.StorePKCS11)}
				signatures := 0
				for store, backend := range c.keystoreMap {
					c.keystoreMap[store] = &statedKeyStore{Backend: backend, state: func(signer crypto.Signer) crypto.Signer {
						return signingHook{Signer: signer, signing: func() {
							signatures++
							tc.change(t, keys, attrs)
						}}
					}}
				}
				log := &tlogRecorder{}
				c.transparencyLog = log
				records, err := c.revocationStore.List(ctx, "")
				require.NoError(t, err)
				certs, err := c.certStore.ListCertificates()
				require.NoError(t, err)

				cert, err := sign(c, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs})
				assert.Equal(t, 1, signatures, "the issuer signs once")
				recordsAfter, listErr := c.revocationStore.List(ctx, "")
				require.NoError(t, listErr)
				if tc.want == nil {
					require.NoError(t, err)
					require.NotNil(t, cert)
					assert.Len(t, log.entries, 1)
					assert.Greater(t, len(recordsAfter), len(records))
					return
				}
				require.ErrorIs(t, err, tc.want)
				assert.Nil(t, cert)
				assert.Empty(t, log.entries, "no log names the certificate")
				assert.ElementsMatch(t, records, recordsAfter, "no tenant or key record is written")
				certsAfter, err := c.certStore.ListCertificates()
				require.NoError(t, err)
				assert.Len(t, certsAfter, len(certs), "no certificate is stored")
			})
		}
	}
}

// pssOnlySigner is a signer of a key bound to RSA-PSS: it refuses to sign with
// any other scheme, as a TPM or KMS key created for RSA-PSS does.
type pssOnlySigner struct {
	crypto.Signer
}

var errPSSOnly = errors.New("the key signs with RSA-PSS only")

func (s pssOnlySigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, ok := opts.(*rsa.PSSOptions); !ok {
		return nil, errPSSOnly
	}
	return s.Signer.Sign(random, digest, opts)
}

// TestSignPublisherCSR_IssuerSignatureAlgorithm: the certificate is signed with
// the algorithm configured for the issuer whose key signs, which is the only
// one a key bound to RSA-PSS accepts.
func TestSignPublisherCSR_IssuerSignatureAlgorithm(t *testing.T) {
	ctx := context.Background()
	const issuerName = "Named Issuer"
	setup := func(t *testing.T, mutate func(*MultiIdentityCAConfig)) (*CA, []byte, *SignOptions) {
		c := setupTestCAWith(t, mutate)
		attrs, key := tenantSoftwareKey(t, c, "publisher-algorithm")
		csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
		c.keyStore = &statedKeyStore{Backend: c.keyStore, state: statedIn(types.StorePKCS11)}
		return c, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs}
	}
	pssKeys := func(from *types.KeyConfig) []*types.KeyConfig {
		k := *from
		k.KeyAlgorithm = types.AlgorithmRSA
		k.ECCConfig = nil
		k.RSAConfig = &types.RSAConfig{KeySize: 2048}
		k.SignatureAlgorithm = types.SigSHA384WithRSAPSS
		return []*types.KeyConfig{&k}
	}
	named := func(t *testing.T) (crypto.Signer, *x509.Certificate) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return pssOnlySigner{key}, publisherIssuerCert(t, issuerName, key)
	}
	configure := func(c *CA) {
		identity := c.config.Identity[0]
		identity.Subject.CommonName = issuerName
		identity.Keys = pssKeys(identity.Keys[0])
		c.config.Identity = append(c.config.Identity, identity)
	}

	t.Run("the CA's own key", func(t *testing.T) {
		c, csr, opts := setup(t, func(cfg *MultiIdentityCAConfig) {
			cfg.Identity[0].Keys = pssKeys(cfg.Identity[0].Keys[0])
		})
		for store, backend := range c.keystoreMap {
			c.keystoreMap[store] = &statedKeyStore{Backend: backend, state: func(signer crypto.Signer) crypto.Signer {
				return pssOnlySigner{signer}
			}}
		}
		cert, err := c.SignPublisherCSR(ctx, csr, opts)
		require.NoError(t, err)
		assert.Equal(t, x509.SHA384WithRSAPSS, cert.SignatureAlgorithm)
		issuer, err := c.CACertificate()
		require.NoError(t, err)
		assert.NoError(t, cert.CheckSignatureFrom(issuer))
	})

	t.Run("a named issuer", func(t *testing.T) {
		c, csr, opts := setup(t, nil)
		configure(c)
		opts.Signer, opts.IssuerCert = named(t)
		require.NoError(t, c.certStore.StoreCertificate(opts.IssuerCert))
		cert, err := c.SignPublisherCSR(ctx, csr, opts)
		require.NoError(t, err)
		assert.Equal(t, x509.SHA384WithRSAPSS, cert.SignatureAlgorithm)
		assert.NoError(t, cert.CheckSignatureFrom(opts.IssuerCert))
	})

	t.Run("a foreign issuer that shares the name of an identity", func(t *testing.T) {
		c, csr, opts := setup(t, nil)
		configure(c)
		_, own := named(t)
		require.NoError(t, c.certStore.StoreCertificate(own))
		foreign := newECKey(t, elliptic.P256())
		opts.Signer, opts.IssuerCert = foreign, publisherIssuerCert(t, issuerName, foreign)
		cert, err := c.SignPublisherCSR(ctx, csr, opts)
		require.NoError(t, err)
		assert.Equal(t, determineSignatureAlgorithm(foreign.Public()), cert.SignatureAlgorithm)
	})
}

// statedSigner is a signer with a backend's statement.
type statedSigner struct {
	crypto.Signer
	key kmsprovenance.Key
}

func (s statedSigner) KMSKey() kmsprovenance.Key { return s.key }

// statedIn states that store holds the key and signs with it.
func statedIn(store types.StoreType) func(crypto.Signer) crypto.Signer {
	return func(signer crypto.Signer) crypto.Signer {
		return statedSigner{Signer: signer, key: kmsprovenance.New(store, signer)}
	}
}

func TestSignPublisherCSR_Refusals(t *testing.T) {
	c := setupTestCA(t)
	software := c.keyStore
	attrs, key := tenantSoftwareKey(t, c, "publisher-residency")
	template := &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}}
	csr := codeSigningCSR(t, key, template)
	errStore := errors.New("store is down")
	kms := &statedKeyStore{Backend: software, state: statedIn(types.StorePKCS11)}

	labelled := *attrs
	labelled.StoreType = types.StoreTPM2
	missing := *attrs
	missing.CN = "publisher-missing"
	system, systemKey := boundSoftwareKey(t, c, "publisher-system")
	systemCSR := codeSigningCSR(t, systemKey, template)

	tests := []struct {
		name     string
		keyStore xkms.Backend
		csr      []byte
		opts     *SignOptions
		want     error
	}{
		{name: "no options", keyStore: kms, csr: csr, want: ErrPublisherKeyResidency},
		{name: "no bound key", keyStore: kms, csr: csr, opts: &SignOptions{}, want: ErrPublisherKeyResidency},
		{name: "a software-store key", keyStore: software, csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrPublisherKeyResidency},
		{
			name: "a software key the caller labels tpm2", keyStore: &labelIgnoringKeyStore{software},
			csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: &labelled}, want: ErrPublisherKeyResidency,
		},
		{
			name: "a backend that states the software store", keyStore: &statedKeyStore{Backend: software, state: statedIn(types.StoreSoftware)},
			csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrPublisherKeyResidency,
		},
		{
			name: "a backend that states no store", keyStore: &statedKeyStore{Backend: software, state: func(s crypto.Signer) crypto.Signer {
				return statedSigner{Signer: s}
			}},
			csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrPublisherKeyResidency,
		},
		{
			name: "a backend that names no signer", keyStore: &statedKeyStore{Backend: software, state: func(s crypto.Signer) crypto.Signer {
				return statedSigner{Signer: s, key: kmsprovenance.New(types.StorePKCS11, nil)}
			}},
			csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrPublisherKeyResidency,
		},
		{
			name: "a key that is not the request's", keyStore: kms,
			csr: codeSigningCSR(t, newECKey(t, elliptic.P256()), template), opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrBoundKeyMismatch,
		},
		{
			name: "a statement about a key that is not the request's", keyStore: &statedKeyStore{Backend: software, state: func(s crypto.Signer) crypto.Signer {
				return statedSigner{Signer: s, key: kmsprovenance.New(types.StorePKCS11, newECKey(t, elliptic.P256()))}
			}},
			csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrBoundKeyMismatch,
		},
		{name: "a key the keystore does not hold", keyStore: kms, csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: &missing}, want: ErrBoundKeyNotFound},
		{name: "another tenant's key", keyStore: kms, csr: csr, opts: &SignOptions{TenantID: "other-tenant", BoundKey: attrs}, want: ErrBoundKeyNotFound},
		{name: "a tenant's key for the system tenant", keyStore: kms, csr: csr, opts: &SignOptions{TenantID: "system", BoundKey: attrs}, want: ErrBoundKeyNotFound},
		{name: "a tenant's key for no tenant", keyStore: kms, csr: csr, opts: &SignOptions{BoundKey: attrs}, want: ErrBoundKeyNotFound},
		{name: "the system tenant's key for a tenant", keyStore: kms, csr: systemCSR, opts: &SignOptions{TenantID: testTenant, BoundKey: system}, want: ErrBoundKeyNotFound},
		{name: "no tenant", keyStore: kms, csr: systemCSR, opts: &SignOptions{BoundKey: system}, want: ErrTenantRequired},
		{
			name: "a keystore that fails", keyStore: &statedKeyStore{Backend: software, signErr: errStore},
			csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: errStore,
		},
		{name: "no keystore", csr: csr, opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrKeyStoreRequired},
		{name: "a malformed request", keyStore: kms, csr: []byte("not a request"), opts: &SignOptions{TenantID: testTenant, BoundKey: attrs}, want: ErrInvalidCSR},
		{
			name: "a request the profile refuses, whatever profile the caller names", keyStore: kms,
			csr:  codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject}),
			opts: &SignOptions{TenantID: testTenant, BoundKey: attrs, Profile: ProfileNameCodeSigning}, want: ErrPublisherName,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c.keyStore = tt.keyStore
			cert, err := c.SignPublisherCSR(context.Background(), tt.csr, tt.opts)
			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, cert)
		})
	}

	// The same request and key are issued once the backend states a KMS
	// store: each refusal above is for its own reason.
	c.keyStore = kms
	_, err := c.SignPublisherCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.NoError(t, err)
}

// labelIgnoringKeyStore finds a software key whatever store type the caller
// gives it, so the caller's label is all that says where the key is held.
type labelIgnoringKeyStore struct {
	xkms.Backend
}

func (k *labelIgnoringKeyStore) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	software := *attrs
	software.StoreType = types.StoreSoftware
	return k.Backend.Signer(ctx, &software)
}

// TestSignPublisherCSR_PerAlgorithmClass: the certificate carries the key
// algorithm of the request and the signature algorithm of the issuer's key,
// for every pair. No KMS here holds every algorithm, so the keystore is the
// software backend with a KMS backend's statement; TestSignPublisherCSR_KMSKey
// covers a real one.
func TestSignPublisherCSR_PerAlgorithmClass(t *testing.T) {
	c := setupTestCA(t)
	ctx := context.Background()
	software := c.keyStore
	c.keyStore = &statedKeyStore{Backend: software, state: statedIn(types.StorePKCS11)}

	ecKey := func(curve elliptic.Curve) func(*types.KeyAttributes) error {
		return func(attrs *types.KeyAttributes) error {
			attrs.KeyAlgorithm = x509.ECDSA
			attrs.ECCAttributes = &types.ECCAttributes{Curve: curve}
			_, err := software.GenerateECDSA(ctx, attrs)
			return err
		}
	}
	subjects := []struct {
		name     string
		generate func(*types.KeyAttributes) error
		want     x509.PublicKeyAlgorithm
	}{
		{"rsa-2048", func(attrs *types.KeyAttributes) error {
			attrs.KeyAlgorithm = x509.RSA
			attrs.RSAAttributes = &types.RSAAttributes{KeySize: 2048}
			_, err := software.GenerateRSA(ctx, attrs)
			return err
		}, x509.RSA},
		{"ecdsa-p256", ecKey(elliptic.P256()), x509.ECDSA},
		{"ecdsa-p384", ecKey(elliptic.P384()), x509.ECDSA},
		{"ecdsa-p521", ecKey(elliptic.P521()), x509.ECDSA},
		{"ed25519", func(attrs *types.KeyAttributes) error {
			attrs.KeyAlgorithm = x509.Ed25519
			_, err := software.GenerateEd25519(ctx, attrs)
			return err
		}, x509.Ed25519},
	}

	rsaIssuer, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edIssuer, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	issuers := []struct {
		name string
		key  crypto.Signer
		want x509.SignatureAlgorithm
	}{
		{"rsa-2048", rsaIssuer, x509.SHA256WithRSA},
		{"ecdsa-p256", newECKey(t, elliptic.P256()), x509.ECDSAWithSHA256},
		{"ecdsa-p384", newECKey(t, elliptic.P384()), x509.ECDSAWithSHA384},
		{"ecdsa-p521", newECKey(t, elliptic.P521()), x509.ECDSAWithSHA512},
		{"ed25519", edIssuer, x509.PureEd25519},
	}
	issuerCerts := make([]*x509.Certificate, len(issuers))
	for i, issuer := range issuers {
		issuerCerts[i] = publisherIssuerCert(t, "Issuer "+issuer.name, issuer.key)
	}

	for _, subject := range subjects {
		attrs := &types.KeyAttributes{CN: "publisher-" + subject.name, TenantID: testTenant, StoreType: types.StoreSoftware, KeyType: types.KeyTypeSigning}
		require.NoError(t, subject.generate(attrs))
		key, err := software.Signer(ctx, attrs)
		require.NoError(t, err)
		csr := codeSigningCSR(t, key, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})
		wantKey, err := x509.MarshalPKIXPublicKey(key.Public())
		require.NoError(t, err)

		for i, issuer := range issuers {
			t.Run(subject.name+" signed by "+issuer.name, func(t *testing.T) {
				cert, err := c.SignPublisherCSR(ctx, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs, Signer: issuer.key, IssuerCert: issuerCerts[i]})
				require.NoError(t, err)
				assert.Equal(t, subject.want, cert.PublicKeyAlgorithm)
				assert.Equal(t, wantKey, cert.RawSubjectPublicKeyInfo)
				assert.Equal(t, issuer.want, cert.SignatureAlgorithm)
				require.NoError(t, cert.CheckSignatureFrom(issuerCerts[i]))
			})
		}
	}
}

// publisherIssuerCert self-signs a CA certificate for key.
func publisherIssuerCert(t *testing.T, cn string, key crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// publisherDER DER-encodes value.
func publisherDER(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	require.NoError(t, err)
	return der
}
