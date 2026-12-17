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
}

func (m *offlineMockCA) OfflineSigningRequests(context.Context) ([]provider.OfflineSigningRequest, error) {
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

func (m *offlineMockCA) AwaitingIssuedCA() []string { return m.awaiting }

func TestOfflineSigningRequests_ListsWaitingChildren(t *testing.T) {
	ca := &offlineMockCA{
		mockCA:   &mockCA{},
		requests: []provider.OfflineSigningRequest{{CommonName: "intermediate", CSR: []byte("csr")}},
		awaiting: []string{"intermediate"},
	}
	svc := setupServiceWithCA(t, ca)

	resp, err := svc.OfflineSigningRequests(context.Background(), &transport.OfflineSigningRequestsRequest{})
	require.NoError(t, err)
	require.Len(t, resp.Requests, 1)
	assert.Equal(t, "intermediate", resp.Requests[0].CommonName)
	assert.Equal(t, []byte("csr"), resp.Requests[0].CSRPEM)
	assert.Equal(t, []string{"intermediate"}, resp.Awaiting)
}

func TestImportIssuedCA_CompletesTheWaitingChild(t *testing.T) {
	ca := &offlineMockCA{mockCA: &mockCA{}, importCN: "intermediate", awaiting: []string{"intermediate"}}
	svc := setupServiceWithCA(t, ca)

	resp, err := svc.ImportIssuedCA(context.Background(), &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.NoError(t, err)
	assert.Equal(t, "intermediate", resp.CommonName)
	assert.Equal(t, []string{}, resp.Awaiting)
	assert.Equal(t, []byte("cert"), ca.imported)
}

func TestImportIssuedCA_RefusalKeepsTheCause(t *testing.T) {
	refused := errors.New("refused")
	ca := &offlineMockCA{mockCA: &mockCA{}, importErr: refused}
	svc := setupServiceWithCA(t, ca)

	resp, err := svc.ImportIssuedCA(context.Background(), &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	assert.Nil(t, resp)
	assert.ErrorIs(t, err, refused)
	var op *ErrCAOperation
	assert.ErrorAs(t, err, &op)
}

func TestImportIssuedCA_RequiresACertificate(t *testing.T) {
	svc := setupServiceWithCA(t, &offlineMockCA{mockCA: &mockCA{}})

	_, err := svc.ImportIssuedCA(context.Background(), nil)
	assert.ErrorIs(t, err, ErrNilRequest)
	_, err = svc.ImportIssuedCA(context.Background(), &transport.ImportIssuedCARequest{})
	assert.ErrorIs(t, err, ErrNilData)
}

func TestOfflineRootOperations_NoCAOrNoOfflineSupport(t *testing.T) {
	svc := setupServiceWithCA(t, nil)
	_, err := svc.OfflineSigningRequests(context.Background(), &transport.OfflineSigningRequestsRequest{})
	assert.ErrorIs(t, err, ErrNotConfigured)

	svc = setupServiceWithCA(t, &mockCA{})
	_, err = svc.OfflineSigningRequests(context.Background(), &transport.OfflineSigningRequestsRequest{})
	assert.ErrorIs(t, err, ErrNotSupported)
	_, err = svc.ImportIssuedCA(context.Background(), &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	assert.ErrorIs(t, err, ErrNotSupported)
}
