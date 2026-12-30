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

package mcp

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/trustrootlist"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// newTrustRootMCP returns a server whose service holds an in-memory
// trust-root store.
func newTrustRootMCP(t *testing.T) *Server {
	t.Helper()
	server := createTestServer(t)
	store, err := truststore.NewDAOStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	require.NoError(t, err)
	server.xkmsService.SetTrustRootStore(store)
	return server
}

// trustRootImport returns an import request for a fresh self-signed CA
// classified as an image signer.
func trustRootImport(t *testing.T) transport.TrustRootImportRequest {
	t.Helper()
	ca, err := testutil.GenerateTestCA()
	require.NoError(t, err)
	return transport.TrustRootImportRequest{
		PEM:     string(ca.CertPEM),
		Purpose: string(truststore.PurposeImageSigner),
		Source:  "mcp",
	}
}

// listTrustRoots lists the roots of purpose, or all of them when it is
// empty, as the system tenant.
func listTrustRoots(t *testing.T, s *Server, purpose truststore.CertPurpose) []transport.TrustRoot {
	t.Helper()
	var list transport.TrustRootListResponse
	require.NoError(t, invokeOIDC(t, s, qrdbsdk.SystemTenantID, "root", "trust.root.list",
		transport.TrustRootListRequest{Purpose: string(purpose)}, &list))
	return list.Roots
}

// trustRootCalls returns one well-formed call of each trust.root.* method,
// naming fingerprint where the method takes one.
func trustRootCalls(t *testing.T, fingerprint string) map[string]any {
	t.Helper()
	named := transport.TrustRootRequest{Fingerprint: fingerprint}
	return map[string]any{
		"trust.root.list":       transport.TrustRootListRequest{},
		"trust.root.get":        named,
		"trust.root.import":     trustRootImport(t),
		"trust.root.quarantine": named,
		"trust.root.remove":     named,
	}
}

// requireTrustRootCode calls method and requires it to fail with code.
func requireTrustRootCode(t *testing.T, s *Server, tenant, method string, params any, code int) error {
	t.Helper()
	var out map[string]any
	err := invokeOIDC(t, s, tenant, "alice", method, params, &out)
	var keyErr *KeyOpError
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, code, keyErr.Code, "%v", err)
	return err
}

// TestTrustRootTools_Lifecycle imports, lists, reads, quarantines and
// removes a root over MCP.
func TestTrustRootTools_Lifecycle(t *testing.T) {
	s := newTrustRootMCP(t)
	sys := qrdbsdk.SystemTenantID
	req := trustRootImport(t)

	var imported transport.TrustRootImportResponse
	require.NoError(t, invokeOIDC(t, s, sys, "root", "trust.root.import", req, &imported))
	assert.Equal(t, transport.TrustRootImportResponse{Added: 1}, imported)
	imported = transport.TrustRootImportResponse{}
	require.NoError(t, invokeOIDC(t, s, sys, "root", "trust.root.import", req, &imported))
	assert.Equal(t, transport.TrustRootImportResponse{Skipped: 1}, imported)

	roots := listTrustRoots(t, s, truststore.PurposeImageSigner)
	require.Len(t, roots, 1)
	assert.Equal(t, "mcp", roots[0].Source)
	assert.Empty(t, roots[0].PEM)
	named := transport.TrustRootRequest{Fingerprint: roots[0].Fingerprint}

	var got transport.TrustRoot
	require.NoError(t, invokeOIDC(t, s, sys, "root", "trust.root.get", named, &got))
	assert.Equal(t, named.Fingerprint, got.Fingerprint)
	assert.Equal(t, req.PEM, got.PEM)

	var quarantined transport.TrustRoot
	require.NoError(t, invokeOIDC(t, s, sys, "root", "trust.root.quarantine", named, &quarantined))
	assert.Equal(t, named.Fingerprint, quarantined.Fingerprint)
	assert.Equal(t, string(truststore.PurposeSynced), quarantined.Purpose)
	assert.Empty(t, listTrustRoots(t, s, truststore.PurposeImageSigner))

	var removed map[string]string
	require.NoError(t, invokeOIDC(t, s, sys, "root", "trust.root.remove", named, &removed))
	assert.Equal(t, map[string]string{"fingerprint": named.Fingerprint}, removed)
	requireTrustRootCode(t, s, sys, "trust.root.get", named, sdkssh.JSONRPCCodeNotFound)
}

// TestTrustRootTools_TenantRefused refuses a tenant administrator on every
// trust.root.* method and leaves the store as it was.
func TestTrustRootTools_TenantRefused(t *testing.T) {
	s := newTrustRootMCP(t)
	var imported transport.TrustRootImportResponse
	require.NoError(t, invokeOIDC(t, s, qrdbsdk.SystemTenantID, "root", "trust.root.import", trustRootImport(t), &imported))
	before := listTrustRoots(t, s, "")
	require.Len(t, before, 1)

	for method, params := range trustRootCalls(t, before[0].Fingerprint) {
		t.Run(method, func(t *testing.T) {
			err := requireTrustRootCode(t, s, "tenant-a", method, params, sdkssh.JSONRPCCodeNotFound)
			assert.ErrorIs(t, err, qrdbsdk.ErrTenantMissing)
			// The same root, its purpose included, and no other.
			assert.Equal(t, before, listTrustRoots(t, s, ""))
		})
	}
	assert.Equal(t, string(truststore.PurposeImageSigner), before[0].Purpose)
}

// TestTrustRootTools_MapErrors maps each refusal of a system-tenant call to
// its JSON-RPC code.
func TestTrustRootTools_MapErrors(t *testing.T) {
	s := newTrustRootMCP(t)
	absent := transport.TrustRootRequest{Fingerprint: strings.Repeat("0", 64)} // well-formed SHA-256, never imported
	malformed := transport.TrustRootRequest{Fingerprint: "00"}

	tests := []struct {
		name, method string
		params       any
		code         int
	}{
		{"get unknown root", "trust.root.get", absent, sdkssh.JSONRPCCodeNotFound},
		{"quarantine unknown root", "trust.root.quarantine", absent, sdkssh.JSONRPCCodeNotFound},
		{"remove unknown root", "trust.root.remove", absent, sdkssh.JSONRPCCodeNotFound},
		{"get malformed fingerprint", "trust.root.get", malformed, ErrCodeInvalidParams},
		{"quarantine malformed fingerprint", "trust.root.quarantine", malformed, ErrCodeInvalidParams},
		{"remove malformed fingerprint", "trust.root.remove", malformed, ErrCodeInvalidParams},
		{"list unknown purpose", "trust.root.list", transport.TrustRootListRequest{Purpose: "bogus"}, ErrCodeInvalidParams},
		{"import not a certificate", "trust.root.import", transport.TrustRootImportRequest{PEM: "not a certificate"}, ErrCodeInvalidParams},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireTrustRootCode(t, s, qrdbsdk.SystemTenantID, tt.method, tt.params, tt.code)
		})
	}
}

// applyTrustRootList makes a signed list that carries one fresh root the
// owner of the image-signer purpose, and returns that root's fingerprint.
func applyTrustRootList(t *testing.T, s *Server) string {
	t.Helper()
	authority, err := testutil.GenerateTestCA()
	require.NoError(t, err)
	root, err := testutil.GenerateTestCA()
	require.NoError(t, err)

	payload, err := json.Marshal(truststore.RootList{
		Purpose:  truststore.PurposeImageSigner,
		Sequence: 1,
		Roots:    [][]byte{root.Cert.Raw},
	})
	require.NoError(t, err)
	digest := sha256.Sum256(dsse.PAE(truststore.RootListPayloadType, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, authority.Key, digest[:])
	require.NoError(t, err)
	signed, err := json.Marshal(dsse.Envelope{
		PayloadType: truststore.RootListPayloadType,
		Payload:     payload,
		Signatures:  []dsse.Signature{{KeyID: truststore.Fingerprint(authority.Cert), Sig: sig}},
	})
	require.NoError(t, err)
	_, err = s.xkmsService.TrustRootStore().ApplyRootList(t.Context(),
		truststore.RootListAuthority{Purpose: truststore.PurposeImageSigner, Certificate: authority.Cert}, signed)
	require.NoError(t, err)
	return truststore.Fingerprint(root.Cert)
}

// TestTrustRootTools_RemoveListManagedRefused refuses to remove a root a
// signed list carries and leaves it in place. JSON-RPC has no failed
// precondition code, so the refusal is told from a server fault by its
// classification, which lets the client see its text.
func TestTrustRootTools_RemoveListManagedRefused(t *testing.T) {
	s := newTrustRootMCP(t)
	fingerprint := applyTrustRootList(t, s)
	before := listTrustRoots(t, s, truststore.PurposeImageSigner)
	require.Len(t, before, 1)
	require.Equal(t, fingerprint, before[0].Fingerprint)

	err := requireTrustRootCode(t, s, qrdbsdk.SystemTenantID, "trust.root.remove",
		transport.TrustRootRequest{Fingerprint: fingerprint}, ErrCodeInternalError)
	require.ErrorIs(t, err, trustrootlist.ErrManaged)
	assert.False(t, withheld(err), "the refusal is reported as a server fault")
	assert.Equal(t, before, listTrustRoots(t, s, truststore.PurposeImageSigner))
}

// TestTrustRootTools_Unavailable answers service unavailable on every
// trust.root.* method when no store is wired.
func TestTrustRootTools_Unavailable(t *testing.T) {
	s := createTestServer(t)
	for method, params := range trustRootCalls(t, strings.Repeat("0", 64)) {
		t.Run(method, func(t *testing.T) {
			requireTrustRootCode(t, s, qrdbsdk.SystemTenantID, method, params, ErrCodeServiceUnavailable)
		})
	}
}
