// Copyright (c) 2025 Jeremy Hahn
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

package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func keyIDOf(attrs *types.KeyAttributes) string {
	rec := persistedIssuedKey{
		CN: attrs.CN, TenantID: attrs.TenantID, Partition: string(attrs.Partition),
		StoreType: string(attrs.StoreType), KeyType: attrs.KeyType, KeyAlgorithm: attrs.KeyAlgorithm,
	}
	return rec.canonicalKeyID()
}

func requireKeyKept(t *testing.T, ca *CA, attrs *types.KeyAttributes) {
	t.Helper()
	_, err := ca.keyStore.Signer(context.Background(), attrs)
	require.NoError(t, err, "the key must be kept")
}

func requireKeyDeleted(t *testing.T, ca *CA, attrs *types.KeyAttributes) {
	t.Helper()
	_, err := ca.keyStore.Signer(context.Background(), attrs)
	require.True(t, errors.Is(err, backendpkg.ErrKeyNotFound), "the key must be deleted, got %v", err)
}

// TestIssuance_RefusedWhileAnotherNodeCleansTheKey: a cleanup on another
// node posts its claim on the key before it scans the records. An issuance
// that would reuse the key finds the claim after writing its record, and
// stops: nothing is published and its record is removed.
func TestIssuance_RefusedWhileAnotherNodeCleansTheKey(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	issueWithKey(t, ca, "claim-first.example.com", attrs)

	claim := keyCleanupClaimKey(keyIDOf(attrs), big.NewInt(424242))
	require.NoError(t, ca.revocationStore.Put(ctx, claim, []byte("424242")))
	before, err := ca.revocationStore.List(ctx, issuedKeyPrefix)
	require.NoError(t, err)

	again := *attrs
	_, err = ca.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant, Subject: Subject{CommonName: "claim-second.example.com"}, Valid: 1, KeyAttributes: &again,
	})
	require.ErrorIs(t, err, ErrKeyCleanupPending)
	_, err = ca.certStore.GetCertificate("claim-second.example.com")
	require.ErrorIs(t, err, certstore.ErrCertNotFound, "a refused issuance publishes nothing")
	after, err := ca.revocationStore.List(ctx, issuedKeyPrefix)
	require.NoError(t, err)
	assert.Equal(t, len(before), len(after), "a refused issuance leaves no record")

	require.NoError(t, ca.revocationStore.Delete(ctx, claim))
	issueWithKey(t, ca, "claim-second.example.com", attrs)
}

// TestRevokeCert_KeepsAKeyAnotherNodeIsIssuingWith: another node has
// written its pending record for the key and not yet published. The
// cleanup cannot tell an issuance in flight from an abandoned one inside the
// grace period, so it keeps the key and reports the cleanup inconclusive.
// Once that issuance commits, the resumed cleanup finds a live certificate
// and keeps the key for good.
func TestRevokeCert_KeepsAKeyAnotherNodeIsIssuingWith(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	first := issueWithKey(t, ca, "inflight-first.example.com", attrs)

	inflight := big.NewInt(9001)
	require.NoError(t, ca.reserveIssuedKey(ctx, inflight, attrs, false))

	err := ca.RevokeCert(ctx, first, RevokeOptions{DeleteKeys: true})
	require.ErrorIs(t, err, ErrKeyCleanupInconclusive)
	requireKeyKept(t, ca, attrs)
	claims, err := ca.revocationStore.List(ctx, keyCleanupClaimDir(keyIDOf(attrs)))
	require.NoError(t, err)
	assert.Empty(t, claims, "the cleanup removes its claim on every return")

	require.NoError(t, ca.commitIssuedKey(ctx, inflight))
	require.NoError(t, ca.RevokeCert(ctx, first, RevokeOptions{DeleteKeys: true}))
	requireKeyKept(t, ca, attrs)
}

// TestRevokeCert_ReconcilesAnAbandonedIssuance: a node stopped after it
// wrote its pending record and before it published. Past the grace period
// the cleanup declares the issuance abandoned, drops its record and deletes
// the key; an issuance that resumes after that cannot commit.
func TestRevokeCert_ReconcilesAnAbandonedIssuance(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	first := issueWithKey(t, ca, "abandoned-first.example.com", attrs)

	abandoned := big.NewInt(9002)
	require.NoError(t, ca.reserveIssuedKey(ctx, abandoned, attrs, false))
	grace := issuedKeyPendingGrace
	issuedKeyPendingGrace = 0
	t.Cleanup(func() { issuedKeyPendingGrace = grace })

	require.NoError(t, ca.RevokeCert(ctx, first, RevokeOptions{DeleteKeys: true}))
	requireKeyDeleted(t, ca, attrs)
	rec, err := ca.readIssuedKeyRecord(ctx, abandoned)
	require.NoError(t, err)
	assert.Nil(t, rec, "the abandoned record is removed")

	require.ErrorIs(t, ca.commitIssuedKey(ctx, abandoned), ErrKeyCleanupPending,
		"an issuance declared abandoned cannot commit")
}

// TestRevokeCert_CommittedIssuanceIsNeverAbandoned: a pending record whose
// issuance committed is live however old it is.
func TestRevokeCert_CommittedIssuanceIsNeverAbandoned(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	first := issueWithKey(t, ca, "committed-first.example.com", attrs)

	committed := big.NewInt(9003)
	require.NoError(t, ca.reserveIssuedKey(ctx, committed, attrs, false))
	require.NoError(t, ca.commitIssuedKey(ctx, committed))
	grace := issuedKeyPendingGrace
	issuedKeyPendingGrace = 0
	t.Cleanup(func() { issuedKeyPendingGrace = grace })

	require.NoError(t, ca.RevokeCert(ctx, first, RevokeOptions{DeleteKeys: true}))
	requireKeyKept(t, ca, attrs)
}

// TestRevokeCert_BackendNameDoesNotSplitAKey: one request leaves Backend
// empty, the other names a backend; the CA's keystore stores both under one
// key ID, so the records name one key and revoking one keeps it for the
// other.
func TestRevokeCert_BackendNameDoesNotSplitAKey(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	named := *attrs
	named.Backend = string(attrs.StoreType)
	first := issueWithKey(t, ca, "backend-empty.example.com", attrs)
	second := issueWithKey(t, ca, "backend-named.example.com", &named)
	require.True(t, sameRevokedPublicKey(first.PublicKey, second.PublicKey), "both issuances must reuse the key")

	require.NoError(t, ca.RevokeCert(ctx, first, RevokeOptions{DeleteKeys: true}))
	requireKeyKept(t, ca, attrs)
	require.NoError(t, ca.RevokeCert(ctx, second, RevokeOptions{DeleteKeys: true}))
	requireKeyDeleted(t, ca, attrs)
}

// TestRevokeCert_BoundCSRKeepsTheKeyLive: a bound CSR certifies a CA-held
// key for another subject. Its record keeps the key from the owner's
// cleanup, and its own revocation never deletes the key.
func TestRevokeCert_BoundCSRKeepsTheKeyLive(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	owner := issueWithKey(t, ca, "bound-owner.example.com", attrs)

	signer, err := ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "bound-user.example.com"},
	}, signer)
	require.NoError(t, err)
	boundAttrs := *attrs
	bound, err := ca.SignCSR(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), &SignOptions{
		TenantID: testTenant,
		BoundKey: &boundAttrs,
	})
	require.NoError(t, err)
	rec, err := ca.readIssuedKeyRecord(ctx, bound.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, rec, "the bound certificate records its use of the key")
	assert.True(t, rec.Bound)

	require.NoError(t, ca.RevokeCert(ctx, owner, RevokeOptions{DeleteKeys: true}))
	requireKeyKept(t, ca, attrs)
	require.NoError(t, ca.RevokeCert(ctx, bound, RevokeOptions{DeleteKeys: true}))
	requireKeyKept(t, ca, attrs)
	rec, err = ca.readIssuedKeyRecord(ctx, bound.SerialNumber)
	require.NoError(t, err)
	assert.Nil(t, rec, "the bound record is removed with its revocation")
}

// TestRevokeCert_UnreadableSharerRevocationKeepsTheKey: a sharer's
// revocation record that cannot be decoded, or names another serial, does
// not prove the sharer revoked: the key is kept.
func TestRevokeCert_UnreadableSharerRevocationKeepsTheKey(t *testing.T) {
	for name, blob := range map[string][]byte{
		"malformed":    []byte("{not json"),
		"other serial": []byte(`{"serial":"1","reason":0,"revoked_at":"2026-01-01T00:00:00Z"}`),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ca := setupTestCA(t)
			attrs := sharedKeyAttrs(t, "")
			first := issueWithKey(t, ca, "corrupt-first.example.com", attrs)
			second := issueWithKey(t, ca, "corrupt-second.example.com", attrs)
			require.NoError(t, ca.revocationStore.Put(ctx, revocationKey(second.SerialNumber)+".json", blob))

			err := ca.RevokeCert(ctx, first, RevokeOptions{DeleteKeys: true})
			require.ErrorIs(t, err, ErrKeyCleanupInconclusive)
			require.ErrorIs(t, err, ErrRevocationRecordCorrupt)
			requireKeyKept(t, ca, attrs)
		})
	}
}

// flakyReadCertStore fails its first GetCertificate, as a store does during
// a transient outage.
type flakyReadCertStore struct {
	certstore.CertStore
	failed atomic.Bool
}

func (c *flakyReadCertStore) GetCertificate(cn string) (*x509.Certificate, error) {
	if c.failed.CompareAndSwap(false, true) {
		return nil, errors.New("certstore: transient read failure")
	}
	return c.CertStore.GetCertificate(cn)
}

func (c *flakyReadCertStore) DeleteCertificateIfMatch(cert *x509.Certificate) (bool, error) {
	return c.CertStore.(conditionalCertDeleter).DeleteCertificateIfMatch(cert)
}

// TestRevokeCert_RetryResumesACleanupAfterATransientReadFailure: the
// revocation is durable, but a failed certificate read keeps the
// certificate and key. A matching retry resumes the cleanup.
func TestRevokeCert_RetryResumesACleanupAfterATransientReadFailure(t *testing.T) {
	ctx := context.Background()
	ca := setupTestCA(t)
	attrs := sharedKeyAttrs(t, "")
	cert := issueWithKey(t, ca, "flaky-read.example.com", attrs)
	ca.certStore = &flakyReadCertStore{CertStore: ca.certStore}

	err := ca.RevokeCert(ctx, cert, RevokeOptions{DeleteKeys: true})
	require.ErrorIs(t, err, ErrKeyCleanupInconclusive)
	requireKeyKept(t, ca, attrs)
	revoked, err := ca.lookupRevocation(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, revoked, "the revocation itself is durable")

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{DeleteKeys: true}))
	requireKeyDeleted(t, ca, attrs)
	_, err = ca.certStore.GetCertificate("flaky-read.example.com")
	require.ErrorIs(t, err, certstore.ErrCertNotFound)
}
