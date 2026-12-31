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
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestAppraiseRoute_NamesAnUnregisteredFormatClass proves a server whose
// registry has no TPM format answers a quote with 400 and the name of the
// class, not with a server fault that hides it.
func TestAppraiseRoute_NamesAnUnregisteredFormatClass(t *testing.T) {
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	appraiser, err := appraisal.NewAppraiser(store, appraisal.WithFormats(format.NewRegistry()))
	require.NoError(t, err)
	svc := &xkms.XKMSService{}
	svc.SetAttestationAppraiser(appraiser)

	body, err := json.Marshal(&transport.AppraiseAttestationQuoteRequest{
		AKCertificatePEM: testAKRootPEM(t), Quote: []byte{1}, Signature: []byte{1}, Nonce: []byte{1},
		PCRs: map[uint32][]byte{0: make([]byte, 32)}, ReferenceValues: "golden",
	})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	appraisalRouter(svc, acmeIdentity()).ServeHTTP(w, httptest.NewRequest(http.MethodPost, wire.AttestationAppraisePath, bytes.NewReader(body)))

	assert.Equal(t, http.StatusBadRequest, w.Code)
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Contains(t, resp.Error, `format: not registered: "tpm"`)
}
