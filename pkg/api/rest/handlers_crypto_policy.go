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

package rest

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// CryptoPolicyHandlers serves the crypto policies over REST, the server side
// of wire.CryptoPolicyClient. The routes gate on the crypto_policy resource
// (routes.go), matching the gRPC/MCP/Unix CryptoPolicy* handlers.
type CryptoPolicyHandlers struct {
	servicer transport.CryptoPolicyServicer
}

// NewCryptoPolicyHandlers returns the crypto-policy handlers over servicer.
func NewCryptoPolicyHandlers(servicer transport.CryptoPolicyServicer) *CryptoPolicyHandlers {
	return &CryptoPolicyHandlers{servicer: servicer}
}

// cryptoPolicyClassOf classifies a crypto-policy error through
// apierrors.CryptoPolicySentinelClasses, the table every transport shares.
func cryptoPolicyClassOf(err error) (apierrors.Class, bool) {
	return apierrors.ClassOf(apierrors.CryptoPolicySentinelClasses, err)
}

// GetHandler handles GET /crypto-policy?scope=&tenant=.
func (h *CryptoPolicyHandlers) GetHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := transport.CryptoPolicyRequest{Scope: q.Get("scope"), Tenant: q.Get("tenant")}
	resp, err := h.servicer.CryptoPolicyGet(r.Context(), &req)
	respondClassified(w, resp, err, http.StatusOK, cryptoPolicyClassOf)
}

// SetHandler handles PUT /crypto-policy. The body is bounded by the route's
// BodyLimitMiddleware (DefaultMaxBodyBytes) and decoded strictly, as the CLI
// decodes a policy file: a field the API does not name, or data after the
// request object, is refused 400 rather than silently dropped.
func (h *CryptoPolicyHandlers) SetHandler(w http.ResponseWriter, r *http.Request) {
	// An unknown field is refused: a misspelled allow-list would otherwise
	// be dropped, and an empty one allows every supported name.
	var req transport.CryptoPolicySetRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}
	// A second value or trailing bytes make the body malformed: nothing is
	// committed from a body that is not exactly one document.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, ErrInvalidRequest, http.StatusBadRequest)
		return
	}
	resp, err := h.servicer.CryptoPolicySet(r.Context(), &req)
	respondClassified(w, resp, err, http.StatusOK, cryptoPolicyClassOf)
}
