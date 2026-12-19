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
	"context"
	"errors"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// The attestation Verifier's appraisal API (row 1660) over the MCP JSON-RPC
// methods attestation.endorsement.*, attestation.reference_values.* and
// attestation.appraise.

var _ transport.AttestationAppraisalService = (*Transport)(nil)

// appraisalCall sends one appraisal request and decodes the result into a R.
// evidenceRefusal restores a device evidence refusal: the server prefixes
// the tool error of a refusal with appraisal.EvidenceRefusedCode, and the
// returned error then matches appraisal.ErrEvidenceRefused. Any other error
// is returned unchanged.
func evidenceRefusal(err error) error {
	var rpcErr *mcptool.RPCError
	if errors.As(err, &rpcErr) && strings.HasPrefix(rpcErr.Message, appraisal.EvidenceRefusedCode+": ") {
		return &appraisal.RemoteEvidenceRefusedError{Cause: err}
	}
	return err
}

// appraisalDelete sends one appraisal delete request.
// PutAttestationEndorsement stores a trust anchor.
func (t *Transport) PutAttestationEndorsement(ctx context.Context, req *transport.PutAttestationEndorsementRequest) (*transport.AttestationEndorsement, error) {
	return t.keystore().PutAttestationEndorsement(ctx, req)
}

// ListAttestationEndorsements lists the trust anchors, optionally by kind.
func (t *Transport) ListAttestationEndorsements(ctx context.Context, req *transport.ListAttestationEndorsementsRequest) (*transport.ListAttestationEndorsementsResponse, error) {
	return t.keystore().ListAttestationEndorsements(ctx, req)
}

// DeleteAttestationEndorsement removes a trust anchor.
func (t *Transport) DeleteAttestationEndorsement(ctx context.Context, req *transport.DeleteAttestationEndorsementRequest) error {
	return t.keystore().DeleteAttestationEndorsement(ctx, req)
}

// PutAttestationReferenceValues verifies a signed CoRIM and stores its
// reference values.
func (t *Transport) PutAttestationReferenceValues(ctx context.Context, req *transport.PutAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	return t.keystore().PutAttestationReferenceValues(ctx, req)
}

// GetAttestationReferenceValues returns stored reference values.
func (t *Transport) GetAttestationReferenceValues(ctx context.Context, req *transport.GetAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	return t.keystore().GetAttestationReferenceValues(ctx, req)
}

// ListAttestationReferenceValues lists the stored reference values.
func (t *Transport) ListAttestationReferenceValues(ctx context.Context) (*transport.ListAttestationReferenceValuesResponse, error) {
	return t.keystore().ListAttestationReferenceValues(ctx)
}

// DeleteAttestationReferenceValues removes stored reference values.
func (t *Transport) DeleteAttestationReferenceValues(ctx context.Context, req *transport.DeleteAttestationReferenceValuesRequest) error {
	return t.keystore().DeleteAttestationReferenceValues(ctx, req)
}

// AppraiseAttestationQuote appraises a TPM quote and returns the attestation
// result.
func (t *Transport) AppraiseAttestationQuote(ctx context.Context, req *transport.AppraiseAttestationQuoteRequest) (*transport.AttestationResult, error) {
	if req == nil {
		return nil, appraisal.ErrNilRequest
	}
	res, err := t.keystore().AppraiseAttestationQuote(ctx, req)
	if err != nil {
		return nil, evidenceRefusal(err)
	}
	return res, nil
}
