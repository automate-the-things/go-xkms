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

package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// A write body is exactly one JSON object: null, a second value or trailing
// bytes are refused with 400 before the store sees anything.
func TestAttestationAppraisalREST_WriteBodyIsOneObject(t *testing.T) {
	svc := signingKeyXKMS(t)
	router := appraisalRouter(svc, acmeIdentity())
	valid := jsonOf(t, &transport.PutAttestationEndorsementRequest{
		Name: "fleet-root", Kind: appraisal.EndorsementAKRoot, CertificatePEM: testAKRootPEM(t),
	})
	for name, body := range map[string]string{
		"null":           "null",
		"trailing bytes": valid + " garbage",
		"second object":  valid + valid,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, wire.AttestationEndorsementsPath, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		})
	}

	listed, err := appraisalClient(t, router).ListAttestationEndorsements(context.Background(), &transport.ListAttestationEndorsementsRequest{})
	require.NoError(t, err)
	assert.Empty(t, listed.Endorsements)
}
