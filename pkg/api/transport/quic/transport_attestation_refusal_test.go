package quic

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// restErrorEnvelope has the JSON fields of the REST server's error response.
type restErrorEnvelope struct {
	Error  string `json:"error"`
	Code   int    `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// TestAttestationAppraisal_DeviceRefusalKeepsItsIdentity drives the REST
// 400 refusal envelope through each QUIC device appraisal call.
func TestAttestationAppraisal_DeviceRefusalKeepsItsIdentity(t *testing.T) {
	envelope, err := json.Marshal(restErrorEnvelope{
		Error:  "device evidence refused",
		Code:   http.StatusBadRequest,
		Reason: appraisal.EvidenceRefusedCode,
	})
	require.NoError(t, err)
	tr, _ := newWireTransport(t, http.StatusBadRequest, string(envelope))
	ctx := context.Background()

	_, err = tr.AppraiseEKCertificate(ctx, &transport.AppraiseEKCertificateRequest{CertificateDER: []byte{0x30, 0x01}})
	assert.ErrorIs(t, err, appraisal.ErrEvidenceRefused)
	_, err = tr.AppraiseAndroidKeyAttestation(ctx, &transport.AppraiseAndroidKeyAttestationRequest{})
	assert.ErrorIs(t, err, appraisal.ErrEvidenceRefused)
}

// TestAttestationAppraisal_PlainBadRequestIsNotARefusal keeps a 400 without
// the refusal reason distinct from a device evidence refusal.
func TestAttestationAppraisal_PlainBadRequestIsNotARefusal(t *testing.T) {
	envelope, err := json.Marshal(restErrorEnvelope{Error: "bad request", Code: http.StatusBadRequest})
	require.NoError(t, err)
	tr, _ := newWireTransport(t, http.StatusBadRequest, string(envelope))

	_, err = tr.AppraiseEKCertificate(context.Background(), &transport.AppraiseEKCertificateRequest{CertificateDER: []byte{0x30, 0x01}})
	require.Error(t, err)
	assert.NotErrorIs(t, err, appraisal.ErrEvidenceRefused)
}
