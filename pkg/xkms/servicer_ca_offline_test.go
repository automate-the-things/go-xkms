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

package xkms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
)

// offlineMockCA is a CA under an offline root: mockCA plus
// provider.OfflineRootCA.
type offlineMockCA struct {
	*mockCA
	requests   []provider.OfflineSigningRequest
	requestErr error
	imported   []byte
	importCN   string
	importErr  error
	awaiting   []string
	listCalls  int
}

func (m *offlineMockCA) OfflineSigningRequests(context.Context) ([]provider.OfflineSigningRequest, error) {
	m.listCalls++
	return m.requests, m.requestErr
}

func (m *offlineMockCA) ImportIssuedCA(_ context.Context, cert []byte) (string, error) {
	m.imported = cert
	if m.importErr != nil {
		return "", m.importErr
	}
	m.awaiting = nil
	return m.importCN, nil
}

func (m *offlineMockCA) AwaitingIssuedCA(context.Context) ([]string, error) { return m.awaiting, nil }

func TestOfflineSigningRequests_ListsWaitingChildren(t *testing.T) {
	ca := &offlineMockCA{
		mockCA:   &mockCA{},
		requests: []provider.OfflineSigningRequest{{CommonName: "intermediate", CSR: []byte("csr")}},
		awaiting: []string{"intermediate"},
	}
	svc := setupServiceWithCA(t, ca)

	resp, err := svc.OfflineSigningRequests(systemCtx(), &transport.OfflineSigningRequestsRequest{})
	require.NoError(t, err)
	require.Len(t, resp.Requests, 1)
	assert.Equal(t, "intermediate", resp.Requests[0].CommonName)
	assert.Equal(t, []byte("csr"), resp.Requests[0].CSRPEM)
	assert.Equal(t, []string{"intermediate"}, resp.Awaiting)
}

func TestImportIssuedCA_CompletesTheWaitingChild(t *testing.T) {
	ca := &offlineMockCA{mockCA: &mockCA{}, importCN: "intermediate", awaiting: []string{"intermediate"}}
	svc := setupServiceWithCA(t, ca)

	resp, err := svc.ImportIssuedCA(systemCtx(), &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.NoError(t, err)
	assert.Equal(t, "intermediate", resp.CommonName)
	assert.Equal(t, []string{}, resp.Awaiting)
	assert.Equal(t, []byte("cert"), ca.imported)
}

func TestImportIssuedCA_RefusalKeepsTheCause(t *testing.T) {
	refused := errors.New("refused")
	ca := &offlineMockCA{mockCA: &mockCA{}, importErr: refused}
	svc := setupServiceWithCA(t, ca)

	resp, err := svc.ImportIssuedCA(systemCtx(), &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	assert.Nil(t, resp)
	assert.ErrorIs(t, err, refused)
	var op *ErrCAOperation
	assert.ErrorAs(t, err, &op)
}

func TestImportIssuedCA_RequiresACertificate(t *testing.T) {
	svc := setupServiceWithCA(t, &offlineMockCA{mockCA: &mockCA{}})

	_, err := svc.ImportIssuedCA(systemCtx(), nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.ImportIssuedCA(systemCtx(), &transport.ImportIssuedCARequest{})
	assert.ErrorIs(t, err, ErrNilData)
}

func TestOfflineRootOperations_NoCAOrNoOfflineSupport(t *testing.T) {
	svc := setupServiceWithCA(t, nil)
	_, err := svc.OfflineSigningRequests(systemCtx(), &transport.OfflineSigningRequestsRequest{})
	assert.ErrorIs(t, err, ErrNotConfigured)

	svc = setupServiceWithCA(t, &mockCA{})
	_, err = svc.OfflineSigningRequests(systemCtx(), &transport.OfflineSigningRequestsRequest{})
	assert.ErrorIs(t, err, ErrNotSupported)
	_, err = svc.ImportIssuedCA(systemCtx(), &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	assert.ErrorIs(t, err, ErrNotSupported)
}

// TestOfflineRootOperations_RefuseATenant proves the one CA answers only the
// deployment's administrator: a tenant-scoped caller is refused as not-found
// before the CA is asked, so a tenant issuer can neither list the requests
// nor import a certificate.
func TestOfflineRootOperations_RefuseATenant(t *testing.T) {
	tenant := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin@tenant-a", TenantID: "tenant-a"})
	for name, ctx := range map[string]context.Context{"tenant": tenant} {
		ca := &offlineMockCA{
			mockCA:   &mockCA{},
			requests: []provider.OfflineSigningRequest{{CommonName: "intermediate", CSR: []byte("csr")}},
			awaiting: []string{"intermediate"},
			importCN: "intermediate",
		}
		svc := setupServiceWithCA(t, ca)

		list, err := svc.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
		assert.Nil(t, list, name)
		requireBindingRefusal(t, err, name+" offline signing requests")
		imported, err := svc.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
		assert.Nil(t, imported, name)
		requireBindingRefusal(t, err, name+" import issued ca")
		assert.Nil(t, ca.imported, "%s: the CA is not asked", name)
		assert.Equal(t, 0, ca.listCalls, "%s: the CA is not asked", name)
	}
}
