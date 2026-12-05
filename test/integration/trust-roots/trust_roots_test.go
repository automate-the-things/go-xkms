//go:build integration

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

// Package trustroots_test drives the trust-root store end to end, in
// process like test/integration/clusterca: the module's TrustRoot* verbs
// (the contract every transport serves) on an XKMSService whose store is a
// DAOStore over an on-disk datastore. A restart closes the store and the
// datastore and opens both again on the same directory.
package trustroots_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// rowPurposes are the anchor purposes the SPEC trust-roots row names: CA,
// TCG EK, Android, IDevID and image signer.
var rowPurposes = []truststore.CertPurpose{
	truststore.PurposeUserCA,
	truststore.PurposeTPMManufacturer,
	truststore.PurposeAndroidHardware,
	truststore.PurposeIDevIDIssuer,
	truststore.PurposeImageSigner,
}

// node is one server's view of the store: the service, its store and the
// datastore under them.
type node struct {
	svc     *xkms.XKMSService
	store   *truststore.DAOStore
	backend storage.Backend
}

// startNode opens the datastore in dir and serves the store from it.
func startNode(t *testing.T, dir string) *node {
	t.Helper()
	backend, err := file.New(dir)
	require.NoError(t, err)
	kv, err := kvadapter.New(backend)
	require.NoError(t, err)
	store, err := truststore.NewDAOStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetTrustRootStore(store)
	n := &node{svc: svc, store: store, backend: backend}
	t.Cleanup(n.stop)
	return n
}

// stop closes the store and the datastore; a second call is a no-op.
func (n *node) stop() {
	if n.backend == nil {
		return
	}
	_ = n.store.Close()
	_ = n.backend.Close()
	n.backend = nil
}

func systemCtx() context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "so@example.com", TenantID: qrdbsdk.SystemTenantID,
	})
}

func tenantCtx(tenantID string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "user@" + tenantID, TenantID: tenantID, Roles: []string{"admin"},
	})
}

// issuer is a self-signed root and its key.
type issuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newRoot(t *testing.T, cn string) issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return issuer{cert: cert, key: key}
}

// leaf issues an end-entity certificate under root.
func (root issuer) leaf(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.cert, &key.PublicKey, root.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)
	return serial
}

func pemOf(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

// importRoot imports cert as purpose through the module verb.
func importRoot(t *testing.T, n *node, cert *x509.Certificate, purpose truststore.CertPurpose, source string) *transport.TrustRootImportResponse {
	t.Helper()
	resp, err := n.svc.TrustRootImport(systemCtx(), &transport.TrustRootImportRequest{
		PEM: pemOf(cert), Purpose: string(purpose), Source: source,
	})
	require.NoError(t, err)
	return resp
}

// anchorsChain reports whether leaf verifies under the store's roots of
// purpose, read the way every reader reads them: per check, by purpose.
func anchorsChain(t *testing.T, n *node, purpose truststore.CertPurpose, leaf *x509.Certificate) bool {
	t.Helper()
	roots, err := n.store.CertificatesByPurpose(purpose)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

// TestTrustRoots_ImportListGet: one root of each purpose the row names is
// imported; list by purpose and get by fingerprint return each with its
// purpose; importing them again adds nothing and changes no purpose.
func TestTrustRoots_ImportListGet(t *testing.T) {
	n := startNode(t, t.TempDir())
	ctx := systemCtx()

	roots := make(map[truststore.CertPurpose]*x509.Certificate, len(rowPurposes))
	for _, purpose := range rowPurposes {
		roots[purpose] = newRoot(t, "Root "+string(purpose)).cert
		resp := importRoot(t, n, roots[purpose], purpose, "integration")
		require.Equal(t, 1, resp.Added, purpose)
	}

	check := func() {
		for purpose, cert := range roots {
			list, err := n.svc.TrustRootList(ctx, &transport.TrustRootListRequest{Purpose: string(purpose)})
			require.NoError(t, err)
			require.Len(t, list.Roots, 1, purpose)
			fp := truststore.Fingerprint(cert)
			assert.Equal(t, fp, list.Roots[0].Fingerprint, purpose)

			got, err := n.svc.TrustRootGet(ctx, &transport.TrustRootRequest{Fingerprint: fp})
			require.NoError(t, err)
			assert.Equal(t, string(purpose), got.Purpose)
			assert.Equal(t, pemOf(cert), got.PEM)
		}
	}
	check()

	// A second import of every root, under another purpose, is skipped.
	for _, cert := range roots {
		resp := importRoot(t, n, cert, truststore.PurposeGeneral, "integration")
		assert.Equal(t, 0, resp.Added)
		assert.Equal(t, 1, resp.Skipped)
	}
	check()

	all, err := n.svc.TrustRootList(ctx, &transport.TrustRootListRequest{})
	require.NoError(t, err)
	assert.Len(t, all.Roots, len(rowPurposes))
}

// TestTrustRoots_QuarantineStopsAnchoring: a chain that verifies under an
// imported root is refused once the root is quarantined; the root stays
// listed as synced.
func TestTrustRoots_QuarantineStopsAnchoring(t *testing.T) {
	n := startNode(t, t.TempDir())
	ctx := systemCtx()

	for _, purpose := range rowPurposes {
		root := newRoot(t, "Quarantine "+string(purpose))
		leaf := root.leaf(t, "Leaf "+string(purpose))
		importRoot(t, n, root.cert, purpose, "integration")
		require.True(t, anchorsChain(t, n, purpose, leaf), "%s anchors before quarantine", purpose)

		fp := truststore.Fingerprint(root.cert)
		got, err := n.svc.TrustRootQuarantine(ctx, &transport.TrustRootRequest{Fingerprint: fp})
		require.NoError(t, err)
		assert.Equal(t, string(truststore.PurposeSynced), got.Purpose)

		assert.False(t, anchorsChain(t, n, purpose, leaf), "%s anchors nothing once quarantined", purpose)
		_, err = n.store.Anchors(ctx, truststore.PurposeSynced)
		assert.ErrorIs(t, err, truststore.ErrNotAnchorPurpose)

		got, err = n.svc.TrustRootGet(ctx, &transport.TrustRootRequest{Fingerprint: fp})
		require.NoError(t, err)
		assert.Equal(t, string(truststore.PurposeSynced), got.Purpose, "the quarantined root stays listed")
	}
	synced, err := n.svc.TrustRootList(ctx, &transport.TrustRootListRequest{Purpose: string(truststore.PurposeSynced)})
	require.NoError(t, err)
	assert.Len(t, synced.Roots, len(rowPurposes))
}

// TestTrustRoots_RemoveHoldsAcrossRestart: a removed root is gone from list
// and get and anchors nothing, and stays so after the server restarts on
// the same datastore, including a root the attestation configuration lists,
// which the restart's config import must not bring back.
func TestTrustRoots_RemoveHoldsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	n := startNode(t, dir)
	ctx := systemCtx()

	operator := newRoot(t, "Operator Root")
	operatorLeaf := operator.leaf(t, "Operator Leaf")
	importRoot(t, n, operator.cert, truststore.PurposeIDevIDIssuer, "integration")

	configured := newRoot(t, "Configured Root")
	configuredLeaf := configured.leaf(t, "Configured Leaf")
	configOpts := &truststore.AddCertificateOptions{Purpose: truststore.PurposeIDevIDIssuer, Source: truststore.SourceConfig}
	require.NoError(t, n.store.Add(ctx, configured.cert, configOpts))

	for _, cert := range []*x509.Certificate{operator.cert, configured.cert} {
		require.NoError(t, n.svc.TrustRootRemove(ctx, &transport.TrustRootRequest{Fingerprint: truststore.Fingerprint(cert)}))
	}

	check := func(n *node, when string) {
		list, err := n.svc.TrustRootList(ctx, &transport.TrustRootListRequest{})
		require.NoError(t, err)
		assert.Empty(t, list.Roots, "no removed root is listed %s", when)
		for _, cert := range []*x509.Certificate{operator.cert, configured.cert} {
			_, err := n.svc.TrustRootGet(ctx, &transport.TrustRootRequest{Fingerprint: truststore.Fingerprint(cert)})
			assert.ErrorIs(t, err, truststore.ErrCertificateNotFound, when)
		}
		assert.False(t, anchorsChain(t, n, truststore.PurposeIDevIDIssuer, operatorLeaf), when)
		assert.False(t, anchorsChain(t, n, truststore.PurposeIDevIDIssuer, configuredLeaf), when)
	}
	check(n, "before the restart")

	n.stop()
	restarted := startNode(t, dir)
	// The restarted server imports its attestation configuration again.
	err := restarted.store.Add(ctx, configured.cert, configOpts)
	require.ErrorIs(t, err, truststore.ErrCertificateExists, "the removal's tombstone refuses the config import")
	check(restarted, "after the restart")
}

// TestTrustRoots_TenantCallerRefused: every verb called by a tenant-scoped
// identity is refused as not found, and the store is unchanged.
func TestTrustRoots_TenantCallerRefused(t *testing.T) {
	n := startNode(t, t.TempDir())
	ctx := systemCtx()
	root := newRoot(t, "Platform Root")
	importRoot(t, n, root.cert, truststore.PurposeUserCA, "integration")
	fp := truststore.Fingerprint(root.cert)
	ref := &transport.TrustRootRequest{Fingerprint: fp}
	other := newRoot(t, "Tenant Root")

	tenant := tenantCtx("tenant-a")
	calls := map[string]func() error{
		"list": func() error {
			_, err := n.svc.TrustRootList(tenant, &transport.TrustRootListRequest{})
			return err
		},
		"get": func() error {
			_, err := n.svc.TrustRootGet(tenant, ref)
			return err
		},
		"import": func() error {
			_, err := n.svc.TrustRootImport(tenant, &transport.TrustRootImportRequest{PEM: pemOf(other.cert)})
			return err
		},
		"quarantine": func() error {
			_, err := n.svc.TrustRootQuarantine(tenant, ref)
			return err
		},
		"remove": func() error { return n.svc.TrustRootRemove(tenant, ref) },
	}
	for name, call := range calls {
		err := call()
		require.Error(t, err, name)
		assert.True(t, errors.Is(err, qrdbsdk.ErrTenantMissing), "%s: got %v", name, err)
	}

	list, err := n.svc.TrustRootList(ctx, &transport.TrustRootListRequest{})
	require.NoError(t, err)
	require.Len(t, list.Roots, 1, "the refused import added nothing")
	assert.Equal(t, fp, list.Roots[0].Fingerprint)
	assert.Equal(t, string(truststore.PurposeUserCA), list.Roots[0].Purpose, "the refused quarantine changed nothing")
}
