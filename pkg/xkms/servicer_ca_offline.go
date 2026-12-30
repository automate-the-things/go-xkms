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
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

// getOfflineRootCA returns the CA as a provider.OfflineRootCA (SPEC row
// ca-continuity). The CA is the deployment's one CA, so only the system
// tenant may list or import for it: any other caller is refused with a
// *TenantBindingError that reads as not-found, before the CA is asked.
// Returns ErrNotConfigured if no CA is wired, or ErrNotSupported if the CA
// cannot stand under an offline root.
func (s *XKMSService) getOfflineRootCA(ctx context.Context, op string) (provider.OfflineRootCA, error) {
	if !qrdbsdk.IdentityIsSystemTenant(auth.GetIdentity(ctx)) {
		return nil, refuseTenant(ctx, op, "")
	}
	c := s.ca.load()
	if c == nil {
		return nil, ErrNotConfigured
	}
	offline, ok := c.(provider.OfflineRootCA)
	if !ok {
		return nil, ErrNotSupported
	}
	return offline, nil
}

// OfflineSigningRequests returns the signing requests of the children of an
// offline root still waiting for their certificate, and the identities
// still waiting. A CA whose root key is on this node returns
// ca.ErrNotOfflineRoot.
func (s *XKMSService) OfflineSigningRequests(ctx context.Context, req *transport.OfflineSigningRequestsRequest) (resp *transport.OfflineSigningRequestsResponse, err error) {
	if err := requireIdentity(ctx, "offline signing requests"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpList, caMetricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	offline, err := s.getOfflineRootCA(ctx, "offline signing requests")
	if err != nil {
		return nil, err
	}
	requests, err := offline.OfflineSigningRequests(ctx)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "offline signing requests", Err: err}
	}
	// One snapshot: the awaited identities are those the one call returned
	// a request for, never a second read that may disagree with it.
	resp = &transport.OfflineSigningRequestsResponse{
		Requests: make([]transport.OfflineSigningRequest, 0, len(requests)),
		Awaiting: make([]string, 0, len(requests)),
	}
	for _, r := range requests {
		resp.Requests = append(resp.Requests, transport.OfflineSigningRequest{
			CommonName: r.CommonName,
			CSRPEM:     r.CSR,
		})
		resp.Awaiting = append(resp.Awaiting, r.CommonName)
	}
	return resp, nil
}

// ImportIssuedCA stores one CA certificate the offline root signed for a
// waiting child of the root. A certificate the CA does not wait for is
// refused with ca.ErrIssuedCARefused and nothing is stored; the last import
// makes the CA work.
func (s *XKMSService) ImportIssuedCA(ctx context.Context, req *transport.ImportIssuedCARequest) (resp *transport.ImportIssuedCAResponse, err error) {
	if err := requireIdentity(ctx, "import issued ca"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpImport, caMetricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if len(req.CertificatePEM) == 0 {
		return nil, ErrNilData
	}
	offline, err := s.getOfflineRootCA(ctx, "import issued ca")
	if err != nil {
		return nil, err
	}
	cn, err := offline.ImportIssuedCA(ctx, req.CertificatePEM)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "import issued ca", Err: err}
	}
	awaiting, err := offline.AwaitingIssuedCA(ctx)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "import issued ca", Err: err}
	}
	if awaiting == nil {
		// Never nil, so every transport renders the same empty list.
		awaiting = []string{}
	}
	return &transport.ImportIssuedCAResponse{CommonName: cn, Awaiting: awaiting}, nil
}
