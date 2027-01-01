// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package otapair

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

func pairKey() *transport.OTAImagePublicKeyResponse {
	return &transport.OTAImagePublicKeyResponse{
		Raw: []byte("raw"), COSEKey: []byte("cose-key"), Algorithm: pairAlgorithm,
		PostQuantumRaw: []byte("pq-raw"), PostQuantumCOSEKey: []byte("pq-cose-key"),
	}
}

func TestCheckKeyRequest(t *testing.T) {
	text, levels := "", uint32(0)
	for name, req := range map[string]transport.OTAImageKeyRequest{
		"post_quantum_backend": {PostQuantumBackend: &text},
		"hss_levels":           {HSSLevels: &levels},
		"lms_type":             {LMSType: &text},
		"lmots_type":           {LMOTSType: &text},
	} {
		t.Run(name, func(t *testing.T) {
			for _, algorithm := range []string{"", classicalAlgorithm, "other"} {
				req.Algorithm = algorithm
				require.ErrorIs(t, CheckKeyRequest(&req), transport.ErrInvalidRequest, algorithm)
			}
			req.Algorithm = pairAlgorithm
			assert.NoError(t, CheckKeyRequest(&req))
		})
	}
	assert.NoError(t, CheckKeyRequest(&transport.OTAImageKeyRequest{}), "a request for a single key")
}

func TestExport(t *testing.T) {
	ctx := context.Background()
	classical := &transport.OTAImagePublicKeyResponse{Raw: []byte("raw"), COSEKey: []byte("cose-key")}
	export := func(req *transport.OTAImageKeyRequest, answer *transport.OTAImagePublicKeyResponse) (*transport.OTAImagePublicKeyResponse, error) {
		return Export(ctx, req, func(context.Context, *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
			return answer, nil
		})
	}

	for _, algorithm := range []string{"", classicalAlgorithm} {
		got, err := export(&transport.OTAImageKeyRequest{Algorithm: algorithm}, classical)
		require.NoError(t, err)
		assert.Same(t, classical, got)
	}
	got, err := export(&transport.OTAImageKeyRequest{Algorithm: pairAlgorithm}, pairKey())
	require.NoError(t, err)
	assert.Equal(t, pairKey(), got)

	noRaw, noCOSEKey, otherName := pairKey(), pairKey(), pairKey()
	noRaw.PostQuantumRaw, noCOSEKey.PostQuantumCOSEKey, otherName.Algorithm = nil, nil, classicalAlgorithm
	for name, answer := range map[string]*transport.OTAImagePublicKeyResponse{
		"classical": classical, "no raw key": noRaw, "no COSE_Key": noCOSEKey, "other algorithm": otherName,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := export(&transport.OTAImageKeyRequest{Algorithm: pairAlgorithm}, answer)
			require.ErrorIs(t, err, transport.ErrInvalidResponse)
			assert.Nil(t, got, "no part of the answer is returned")
		})
	}
}

func TestSign(t *testing.T) {
	ctx := context.Background()
	errExport := errors.New("export refused")
	both := &transport.OTAImageSignResponse{Signature: []byte("sig"), PostQuantumSignature: []byte("pq-sig")}
	for name, tc := range map[string]struct {
		data      []byte
		key       *transport.OTAImagePublicKeyResponse
		exportErr error
		answer    *transport.OTAImageSignResponse
		want      error
		exports   int
		signs     int
	}{
		"single key":             {answer: &transport.OTAImageSignResponse{Signature: []byte("sig")}, signs: 1},
		"pair":                   {data: []byte("pq"), key: pairKey(), answer: both, exports: 1, signs: 1},
		"export refused":         {data: []byte("pq"), exportErr: errExport, answer: both, want: errExport, exports: 1},
		"classical key":          {data: []byte{}, key: &transport.OTAImagePublicKeyResponse{}, answer: both, want: transport.ErrInvalidResponse, exports: 1},
		"one signature":          {data: []byte("pq"), key: pairKey(), answer: &transport.OTAImageSignResponse{Signature: []byte("sig")}, want: transport.ErrInvalidResponse, exports: 1, signs: 1},
		"post-quantum half only": {data: []byte("pq"), key: pairKey(), answer: &transport.OTAImageSignResponse{PostQuantumSignature: []byte("pq-sig")}, want: transport.ErrInvalidResponse, exports: 1, signs: 1},
	} {
		t.Run(name, func(t *testing.T) {
			exports, signs := 0, 0
			got, err := Sign(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: "cm4", PostQuantumData: tc.data},
				func(_ context.Context, req *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
					exports++
					assert.Equal(t, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4", Algorithm: pairAlgorithm}, req)
					return tc.key, tc.exportErr
				},
				func(context.Context, *transport.OTAImageSignRequest) (*transport.OTAImageSignResponse, error) {
					signs++
					return tc.answer, nil
				})
			assert.Equal(t, tc.exports, exports)
			assert.Equal(t, tc.signs, signs)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				assert.Nil(t, got, "no part of the answer is returned")
				return
			}
			require.NoError(t, err)
			assert.Same(t, tc.answer, got)
		})
	}
}
