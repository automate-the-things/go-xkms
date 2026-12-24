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

package wire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// The attestation Verifier routes (go-xkms#1660). Endorsements and reference
// values are collections of the caller's tenant; a record is named by the
// AttestationNameParam query parameter.
const (
	AttestationEndorsementsPath         = "/api/v1/attestation/endorsements"
	AttestationReferenceValuesPath      = "/api/v1/attestation/reference-values"
	AttestationReferenceValuesEntryPath = AttestationReferenceValuesPath + "/entry"
	AttestationAppraisePath             = "/api/v1/attestation/appraise"
)

// AttestationNameParam names a record; AttestationKindParam filters the
// endorsement list by kind.
const (
	AttestationNameParam = "name"
	AttestationKindParam = "kind"
)

// attestationNamed returns path naming the record name.
func attestationNamed(path, name string) string {
	return withQuery(path, map[string]string{AttestationNameParam: name})
}

var _ transport.AttestationAppraisalService = AttestationAppraisalClient{}

// AttestationAppraisalClient serves transport.AttestationAppraisalService
// over the REST routes.
type AttestationAppraisalClient struct {
	Do Requester
}

// PutAttestationEndorsement stores a trust anchor.
func (c AttestationAppraisalClient) PutAttestationEndorsement(ctx context.Context, req *transport.PutAttestationEndorsementRequest) (*transport.AttestationEndorsement, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var resp transport.AttestationEndorsement
	if err := callJSON(ctx, c.Do, http.MethodPut, AttestationEndorsementsPath, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ListAttestationEndorsements lists the trust anchors, optionally by kind.
func (c AttestationAppraisalClient) ListAttestationEndorsements(ctx context.Context, req *transport.ListAttestationEndorsementsRequest) (*transport.ListAttestationEndorsementsResponse, error) {
	if req == nil {
		// A nil filter is the empty filter, as for the embedded servicer.
		req = &transport.ListAttestationEndorsementsRequest{}
	}
	path := AttestationEndorsementsPath
	if req.Kind != "" {
		path = withQuery(path, map[string]string{AttestationKindParam: string(req.Kind)})
	}
	var resp transport.ListAttestationEndorsementsResponse
	if err := callJSON(ctx, c.Do, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DeleteAttestationEndorsement removes a trust anchor.
func (c AttestationAppraisalClient) DeleteAttestationEndorsement(ctx context.Context, req *transport.DeleteAttestationEndorsementRequest) error {
	if req == nil {
		return ErrNilRequest
	}
	return callJSON(ctx, c.Do, http.MethodDelete, attestationNamed(AttestationEndorsementsPath, req.Name), nil, nil)
}

// PutAttestationReferenceValues verifies a signed CoRIM and stores its
// reference values.
func (c AttestationAppraisalClient) PutAttestationReferenceValues(ctx context.Context, req *transport.PutAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var resp transport.AttestationReferenceValues
	if err := callJSON(ctx, c.Do, http.MethodPut, AttestationReferenceValuesPath, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GetAttestationReferenceValues returns stored reference values.
func (c AttestationAppraisalClient) GetAttestationReferenceValues(ctx context.Context, req *transport.GetAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var resp transport.AttestationReferenceValues
	if err := callJSON(ctx, c.Do, http.MethodGet, attestationNamed(AttestationReferenceValuesEntryPath, req.Name), nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ListAttestationReferenceValues lists the stored reference values.
func (c AttestationAppraisalClient) ListAttestationReferenceValues(ctx context.Context) (*transport.ListAttestationReferenceValuesResponse, error) {
	var resp transport.ListAttestationReferenceValuesResponse
	if err := callJSON(ctx, c.Do, http.MethodGet, AttestationReferenceValuesPath, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DeleteAttestationReferenceValues removes stored reference values.
func (c AttestationAppraisalClient) DeleteAttestationReferenceValues(ctx context.Context, req *transport.DeleteAttestationReferenceValuesRequest) error {
	if req == nil {
		return ErrNilRequest
	}
	return callJSON(ctx, c.Do, http.MethodDelete, attestationNamed(AttestationReferenceValuesEntryPath, req.Name), nil, nil)
}

// maxAppraiseBodyBytes is the body bound of the appraise route,
// rest.BulkMaxBodyBytes. The REST and QUIC listeners serve the same route.
const maxAppraiseBodyBytes = 4 << 20

// errAppraiseRequestTooLarge refuses a request the appraise route would
// answer with 413.
var errAppraiseRequestTooLarge = errors.New("wire: attestation evidence is over the request body limit of the REST and QUIC transports")

// checkAppraiseBodySize refuses a request whose JSON body is over the bound
// of the appraise route. JSON carries evidence in base64, so a list of about
// 3 MiB fills it.
func checkAppraiseBodySize(req *transport.AppraiseAttestationQuoteRequest) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(body) > maxAppraiseBodyBytes {
		return fmt.Errorf("%w: the body is %d bytes (IMA list %d bytes before base64), the limit is %d bytes",
			errAppraiseRequestTooLarge, len(body), len(req.IMALog), maxAppraiseBodyBytes)
	}
	return nil
}

// AppraiseAttestationQuote appraises a TPM quote. Evidence over the body
// limit of the route is refused before it is sent.
func (c AttestationAppraisalClient) AppraiseAttestationQuote(ctx context.Context, req *transport.AppraiseAttestationQuoteRequest) (*transport.AttestationResult, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if err := checkAppraiseBodySize(req); err != nil {
		return nil, err
	}
	var resp transport.AttestationResult
	if err := callJSON(ctx, c.Do, http.MethodPost, AttestationAppraisePath, req, &resp); err != nil {
		return nil, err
	}
	// A server that predates the IMA list ignores the member and may
	// return a verified verdict that never read it.
	if err := appraisal.CheckIMALogAcknowledged(req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
