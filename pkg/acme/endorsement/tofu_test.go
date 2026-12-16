package endorsement

import (
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The EK of a node an admin bootstraps is accepted trust-on-first-use: the
// approval names the bootstrapping admin and says TOFU, not endorsed
// (go-xkms#2616).
func TestAcceptTOFU_RecordsTheBasis(t *testing.T) {
	req := testRequest(t)
	admin := Endorser{Tenant: "tenant-a", Principal: "admin-1"}
	now := time.Unix(1_800_000_000, 0).UTC()

	a, err := AcceptTOFU(req, admin, now)
	require.NoError(t, err)
	assert.Equal(t, BasisTOFU, a.Basis)
	assert.Equal(t, sha256.Sum256(req.EKPublic), a.EKSHA256)
	assert.Equal(t, "admin-1", a.Principal)
	assert.Equal(t, "tenant-a", a.Tenant)
	assert.Equal(t, now, a.ApprovedAt)
	assert.True(t, a.Matches(req.EKPublic, req.MAC, req.Nonce), "a TOFU acceptance binds the request the node showed")

	// Approve is the admin's endorsement whatever basis the caller names.
	endorsed, err := Approve(req, Endorser{Tenant: "tenant-a", Principal: "admin-1", Basis: BasisTOFU}, now)
	require.NoError(t, err)
	assert.Equal(t, BasisEndorsed, endorsed.Basis)
}

func TestAcceptTOFU_Refused(t *testing.T) {
	req := testRequest(t)
	now := time.Now()

	_, err := AcceptTOFU(req, Endorser{Tenant: "tenant-a"}, now)
	assert.ErrorIs(t, err, ErrEmptyPrincipal)
	_, err = AcceptTOFU(req, Endorser{Principal: "admin-1"}, now)
	assert.ErrorIs(t, err, ErrEmptyTenant)
	bad := req
	bad.Nonce = bad.Nonce[:4]
	_, err = AcceptTOFU(bad, Endorser{Tenant: "tenant-a", Principal: "admin-1"}, now)
	assert.Error(t, err, "a request that does not validate is refused")
}

// The EK certificate of a TOFU node says TOFU; an endorsed one encodes as it
// did before the basis existed, so certificates already issued still parse
// as endorsed.
func TestApprovalExtension_CarriesTheBasis(t *testing.T) {
	admin := Endorser{Tenant: "tenant-a", Principal: "admin-1"}

	tofu, err := AcceptTOFU(testRequest(t), admin, time.Now())
	require.NoError(t, err)
	ext, err := tofu.Extension()
	require.NoError(t, err)
	got, found, err := ParseEndorser(testCertWith(t, ext))
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, Endorser{Tenant: "tenant-a", Principal: "admin-1", Basis: BasisTOFU}, got)

	endorsed, err := Approve(testRequest(t), admin, time.Now())
	require.NoError(t, err)
	ext, err = endorsed.Extension()
	require.NoError(t, err)
	legacy, err := asn1.Marshal(struct {
		Tenant    string `asn1:"utf8"`
		Principal string `asn1:"utf8"`
	}{"tenant-a", "admin-1"})
	require.NoError(t, err)
	assert.Equal(t, legacy, ext.Value, "an endorsed approval encodes as tenant and principal alone")
	got, found, err = ParseEndorser(testCertWith(t, pkix.Extension{Id: OIDEndorser, Value: legacy}))
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, BasisEndorsed, got.Basis)
}

func TestEndorserBasis_UnknownIsRefused(t *testing.T) {
	a, err := Approve(testRequest(t), Endorser{Tenant: "tenant-a", Principal: "admin-1"}, time.Now())
	require.NoError(t, err)
	a.Basis = Basis(7)
	_, err = a.Extension()
	assert.ErrorIs(t, err, ErrMalformedEndorserExtension)

	value, err := asn1.Marshal(struct {
		Tenant    string `asn1:"utf8"`
		Principal string `asn1:"utf8"`
		Basis     asn1.Enumerated
	}{"tenant-a", "admin-1", 7})
	require.NoError(t, err)
	_, _, err = ParseEndorser(testCertWith(t, pkix.Extension{Id: OIDEndorser, Value: value}))
	assert.ErrorIs(t, err, ErrMalformedEndorserExtension)

	assert.Equal(t, "endorsed", BasisEndorsed.String())
	assert.Equal(t, "tofu", BasisTOFU.String())
	b, err := ParseBasis("tofu")
	require.NoError(t, err)
	assert.Equal(t, BasisTOFU, b)
	b, err = ParseBasis("")
	require.NoError(t, err)
	assert.Equal(t, BasisEndorsed, b, "no basis is the admin's endorsement")
	_, err = ParseBasis("pinned")
	assert.True(t, errors.Is(err, ErrUnknownBasis))
}

// The store keeps the basis, so endorse-01 finalize puts TOFU on the EK
// certificate of a bootstrapped node.
func TestApprovalStore_KeepsTheBasis(t *testing.T) {
	ctx := context.Background()
	s := newTestApprovalStore(t)
	now := time.Unix(1_800_000_000, 123_456_789).UTC()
	a, err := AcceptTOFU(testRequest(t), testAdmin(), now)
	require.NoError(t, err)

	require.NoError(t, s.Put(ctx, a))
	got, err := s.TakeApproval(ctx, a.Tenant, a.EKSHA256)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, a, *got)

	a.Basis = Basis(7)
	assert.ErrorIs(t, s.Put(ctx, a), ErrUnknownBasis, "an unknown basis is not stored")
}
