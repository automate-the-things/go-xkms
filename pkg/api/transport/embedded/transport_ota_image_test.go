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

package embedded

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// otaImageService validates the board id the way XKMSService does, so the
// embedded transport is seen to hand the service's typed error back as is.
type otaImageService struct {
	mockService
}

func (s *otaImageService) CreateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.GenerateKeyResponse, error) {
	if _, err := xkms.OTAImageKeyID(req.BoardID); err != nil {
		return nil, err
	}
	return s.mockService.CreateOTAImageKey(ctx, req)
}

func (s *otaImageService) RotateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.RotateKeyResponse, error) {
	if _, err := xkms.OTAImageKeyID(req.BoardID); err != nil {
		return nil, err
	}
	return s.mockService.RotateOTAImageKey(ctx, req)
}

func (s *otaImageService) SignOTAImage(ctx context.Context, req *transport.OTAImageSignRequest) (*transport.OTAImageSignResponse, error) {
	if _, err := xkms.OTAImageKeyID(req.BoardID); err != nil {
		return nil, err
	}
	return s.mockService.SignOTAImage(ctx, req)
}

func newOTAImageTransport(t *testing.T) *Transport {
	t.Helper()
	tr, err := New(&otaImageService{})
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	return tr
}

func TestOTAImageKey_Embedded(t *testing.T) {
	tr := newOTAImageTransport(t)
	ctx := context.Background()

	created, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", created.KeyID)

	rotated, err := tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), rotated.KeyVersion)

	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: "cm4", Data: []byte("image")})
	require.NoError(t, err)
	assert.Equal(t, []byte("sig"), signed.Signature)
	assert.Equal(t, uint32(2), signed.KeyVersion)
}

func TestOTAImageKey_Embedded_InvalidBoard(t *testing.T) {
	tr := newOTAImageTransport(t)
	ctx := context.Background()
	const badBoard = "Bad--Board"

	_, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: badBoard})
	assert.ErrorIs(t, err, xkms.ErrInvalidBoardID)
	_, err = tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: badBoard})
	assert.ErrorIs(t, err, xkms.ErrInvalidBoardID)
	_, err = tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: badBoard, Data: []byte("image")})
	assert.ErrorIs(t, err, xkms.ErrInvalidBoardID)
}

func TestOTAImageKey_Embedded_ExportPublicKey(t *testing.T) {
	tr := newOTAImageTransport(t)

	got, err := tr.ExportOTAImagePublicKey(context.Background(), &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", got.KeyID)
	assert.Equal(t, "cm4", got.BoardID)
	assert.Equal(t, uint32(1), got.Version)
}

func TestOTAImageKey_Embedded_NotConnected(t *testing.T) {
	tr, err := New(&otaImageService{})
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	ctx := context.Background()

	_, err = tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{BoardID: "cm4"})
	assert.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{BoardID: "cm4"})
	assert.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{BoardID: "cm4"})
	assert.ErrorIs(t, err, ErrNotConnected)
}

// otaPairService records the OTA image-key requests it gets and answers with
// every field of a pair set.
type otaPairService struct {
	mockService
	keyRequests []*transport.OTAImageKeyRequest
	signRequest *transport.OTAImageSignRequest
	publicKey   *transport.OTAImagePublicKeyResponse
	signature   *transport.OTAImageSignResponse
}

func (s *otaPairService) CreateOTAImageKey(_ context.Context, req *transport.OTAImageKeyRequest) (*transport.GenerateKeyResponse, error) {
	s.keyRequests = append(s.keyRequests, req)
	return &transport.GenerateKeyResponse{}, nil
}

func (s *otaPairService) RotateOTAImageKey(_ context.Context, req *transport.OTAImageKeyRequest) (*transport.RotateKeyResponse, error) {
	s.keyRequests = append(s.keyRequests, req)
	return &transport.RotateKeyResponse{}, nil
}

func (s *otaPairService) ExportOTAImagePublicKey(_ context.Context, req *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
	s.keyRequests = append(s.keyRequests, req)
	return s.publicKey, nil
}

func (s *otaPairService) SignOTAImage(_ context.Context, req *transport.OTAImageSignRequest) (*transport.OTAImageSignResponse, error) {
	s.signRequest = req
	return s.signature, nil
}

func TestOTAImageKey_Embedded_PairFields(t *testing.T) {
	t.Run("values", func(t *testing.T) {
		checkOTAPairFields(t, "pq-store", 3, "LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W4", []byte("post-quantum-data"))
	})
	t.Run("zero values", func(t *testing.T) {
		checkOTAPairFields(t, "", 0, "", "", []byte{})
	})
}

// checkOTAPairFields sends every field of a pair, with the values given,
// and checks that each one arrives, and that each field of the answer does.
func checkOTAPairFields(t *testing.T, pqBackend string, levels uint32, lmsType, lmotsType string, pqData []byte) {
	t.Helper()
	ctx := context.Background()
	newKeyRequest := func() *transport.OTAImageKeyRequest {
		return &transport.OTAImageKeyRequest{
			Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
			PostQuantumBackend: &pqBackend, HSSLevels: &levels,
			LMSType: &lmsType, LMOTSType: &lmotsType,
		}
	}
	newSignRequest := func() *transport.OTAImageSignRequest {
		return &transport.OTAImageSignRequest{
			Backend: "software", BoardID: "cm4", Data: []byte("classical-digest"),
			DataIsDigest: true, PostQuantumData: pqData,
		}
	}
	newPublicKey := func() *transport.OTAImagePublicKeyResponse {
		return &transport.OTAImagePublicKeyResponse{
			KeyID: "ota-image-cm4", BoardID: "cm4", Version: 7,
			Raw: []byte("raw"), COSEKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
			PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCOSEKey: []byte("post-quantum-cose-key"),
		}
	}
	newSignature := func() *transport.OTAImageSignResponse {
		return &transport.OTAImageSignResponse{
			Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
			Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
		}
	}

	svc := &otaPairService{publicKey: newPublicKey(), signature: newSignature()}
	tr, err := New(svc)
	require.NoError(t, err)
	require.NoError(t, tr.Connect(ctx))
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })

	_, err = tr.CreateOTAImageKey(ctx, newKeyRequest())
	require.NoError(t, err)
	_, err = tr.RotateOTAImageKey(ctx, newKeyRequest())
	require.NoError(t, err)
	exported, err := tr.ExportOTAImagePublicKey(ctx, newKeyRequest())
	require.NoError(t, err)
	assert.Equal(t, newPublicKey(), exported)
	signed, err := tr.SignOTAImage(ctx, newSignRequest())
	require.NoError(t, err)
	assert.Equal(t, newSignature(), signed)

	require.Len(t, svc.keyRequests, 3)
	for _, got := range svc.keyRequests {
		assert.Equal(t, newKeyRequest(), got)
	}
	assert.Equal(t, newSignRequest(), svc.signRequest)
}
