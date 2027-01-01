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

package grpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const otaTestBoard = "stm32-h7"

// otaPublicKey parses an ECDSA public key from a response's PEM.
func otaPublicKey(t *testing.T, pemText string) *ecdsa.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	require.NotNil(t, block, "response carries no public key PEM")
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	ec, ok := pub.(*ecdsa.PublicKey)
	require.True(t, ok, "public key is %T, not ECDSA", pub)
	return ec
}

// verifyOTASignature checks an ES256 OTA_AUTH signature in the RFC 9053
// §2.1 encoding: 32-byte big-endian r, then 32-byte big-endian s.
func verifyOTASignature(t *testing.T, pub *ecdsa.PublicKey, digest, sig []byte) bool {
	t.Helper()
	require.Len(t, sig, 64, "an ES256 OTA signature is r || s, 64 bytes")
	return ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func TestOTAImageKeyRPCs_CreateRotateSign(t *testing.T) {
	s, _ := crossTenantService(t)
	ctx := tenantCtx(crossTenantA)

	created, err := s.CreateOTAImageKey(ctx, &pb.OTAImageKeyRequest{
		BoardId: otaTestBoard, Backend: crossTenantSource, Algorithm: "ES256",
	})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-"+otaTestBoard, created.KeyId)
	assert.Equal(t, elliptic.P256(), otaPublicKey(t, created.PublicKeyPem).Curve)

	rotated, err := s.RotateOTAImageKey(ctx, &pb.OTAImageKeyRequest{
		BoardId: otaTestBoard, Backend: crossTenantSource,
	})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), rotated.KeyVersion)

	digest := sha256.Sum256([]byte("firmware image"))
	signed, err := s.SignOTAImage(ctx, &pb.SignOTAImageRequest{
		BoardId: otaTestBoard, Backend: crossTenantSource, Data: digest[:], DataIsDigest: true,
	})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), signed.KeyVersion, "signs with the current version")
	assert.True(t, verifyOTASignature(t, otaPublicKey(t, rotated.PublicKeyPem), digest[:], signed.Signature),
		"signature does not verify under the rotated key")
}

func TestOTAImageKeyRPCs_InvalidArgument(t *testing.T) {
	s, svc := crossTenantService(t)
	ctx := tenantCtx(crossTenantA)

	// A key created outside the OTA path under a board's key ID, on P-384.
	scoped, err := svc.LookupTenantBackend(crossTenantSource, crossTenantA)
	require.NoError(t, err)
	_, err = scoped.GenerateECDSA(context.Background(), &types.KeyAttributes{
		CN:            "ota-image-p384-board",
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()},
	})
	require.NoError(t, err)

	create := func(req *pb.OTAImageKeyRequest) error {
		_, err := s.CreateOTAImageKey(ctx, req)
		return err
	}
	rotate := func(req *pb.OTAImageKeyRequest) error {
		_, err := s.RotateOTAImageKey(ctx, req)
		return err
	}
	sign := func(req *pb.SignOTAImageRequest) error {
		_, err := s.SignOTAImage(ctx, req)
		return err
	}
	tests := []struct {
		name string
		call func() error
	}{
		{"create malformed board id", func() error {
			return create(&pb.OTAImageKeyRequest{BoardId: "Bad--Board", Backend: crossTenantSource})
		}},
		{"create non-ES256 algorithm", func() error {
			return create(&pb.OTAImageKeyRequest{BoardId: otaTestBoard, Backend: crossTenantSource, Algorithm: "RS256"})
		}},
		{"create missing backend", func() error {
			return create(&pb.OTAImageKeyRequest{BoardId: otaTestBoard})
		}},
		{"rotate malformed board id", func() error {
			return rotate(&pb.OTAImageKeyRequest{BoardId: "bad--board", Backend: crossTenantSource})
		}},
		{"rotate non-ES256 algorithm", func() error {
			return rotate(&pb.OTAImageKeyRequest{BoardId: otaTestBoard, Backend: crossTenantSource, Algorithm: "PS256"})
		}},
		{"rotate non-ES256 key", func() error {
			return rotate(&pb.OTAImageKeyRequest{BoardId: "p384-board", Backend: crossTenantSource})
		}},
		{"sign malformed board id", func() error {
			return sign(&pb.SignOTAImageRequest{BoardId: "-board", Backend: crossTenantSource, Data: []byte("image")})
		}},
		{"sign non-ES256 key", func() error {
			return sign(&pb.SignOTAImageRequest{BoardId: "p384-board", Backend: crossTenantSource, Data: []byte("image")})
		}},
		{"sign missing backend", func() error {
			return sign(&pb.SignOTAImageRequest{BoardId: otaTestBoard, Data: []byte("image")})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, codes.InvalidArgument, status.Code(tc.call()))
		})
	}
}

func TestOTAImageKeyRPCs_UnknownBoardKey(t *testing.T) {
	s, _ := crossTenantService(t)

	_, err := s.RotateOTAImageKey(tenantCtx(crossTenantA), &pb.OTAImageKeyRequest{
		BoardId: otaTestBoard, Backend: crossTenantSource,
	})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestService_ExportOTAImagePublicKey(t *testing.T) {
	s, _ := crossTenantService(t)
	ctx := tenantCtx(crossTenantA)

	created, err := s.CreateOTAImageKey(ctx, &pb.OTAImageKeyRequest{
		BoardId: otaTestBoard, Backend: crossTenantSource, Algorithm: "ES256",
	})
	require.NoError(t, err)

	got, err := s.ExportOTAImagePublicKey(ctx, &pb.OTAImageKeyRequest{
		BoardId: otaTestBoard, Backend: crossTenantSource,
	})
	require.NoError(t, err)
	assert.Equal(t, created.KeyId, got.KeyId)
	assert.Equal(t, otaTestBoard, got.BoardId)
	assert.Equal(t, uint32(1), got.Version)
	require.Len(t, got.Raw, 64)
	assert.NotEmpty(t, got.CoseKey)

	uncompressed, err := otaPublicKey(t, created.PublicKeyPem).Bytes()
	require.NoError(t, err)
	assert.Equal(t, uncompressed[1:], got.Raw, "raw is the uncompressed point without its 0x04 prefix")
}

func TestService_ExportOTAImagePublicKey_NotFound(t *testing.T) {
	s, _ := crossTenantService(t)

	_, err := s.ExportOTAImagePublicKey(tenantCtx(crossTenantA), &pb.OTAImageKeyRequest{
		BoardId: otaTestBoard, Backend: crossTenantSource,
	})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestService_ExportOTAImagePublicKey_PermissionDenied(t *testing.T) {
	xkms.Reset()
	setupXKMSForTest(t)
	defer xkms.Reset()

	_, err := newDeniedService().ExportOTAImagePublicKey(deniedCtx(), &pb.OTAImageKeyRequest{
		BoardId: otaTestBoard, Backend: "test",
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestOTAImageKeyRPCs_NotInitialized(t *testing.T) {
	s := NewService(nil, nil, nil)
	ctx := tenantCtx(crossTenantA)

	_, err := s.CreateOTAImageKey(ctx, &pb.OTAImageKeyRequest{BoardId: otaTestBoard, Backend: crossTenantSource})
	assert.Equal(t, codes.Unavailable, status.Code(err))
	_, err = s.RotateOTAImageKey(ctx, &pb.OTAImageKeyRequest{BoardId: otaTestBoard, Backend: crossTenantSource})
	assert.Equal(t, codes.Unavailable, status.Code(err))
	_, err = s.SignOTAImage(ctx, &pb.SignOTAImageRequest{BoardId: otaTestBoard, Backend: crossTenantSource})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

// TestOTAImageKeyRPCs_PairFields checks that each field of a key pair goes
// from the message to the service and from the service's answer to the message,
// and that a request that sets one is refused.
func TestOTAImageKeyRPCs_PairFields(t *testing.T) {
	pqBackend, levels, lmsType, lmotsType := "pq-store", uint32(3), "LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W4"
	emptyText, zeroLevels := "", uint32(0)
	assert.Equal(t, &transport.OTAImageKeyRequest{
		Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumBackend: &pqBackend, HSSLevels: &levels,
		LMSType: &lmsType, LMOTSType: &lmotsType,
	}, otaImageKeyRequest(&pb.OTAImageKeyRequest{
		Backend: "software", BoardId: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumBackend: &pqBackend, HssLevels: &levels,
		LmsType: &lmsType, LmotsType: &lmotsType,
	}))
	assert.Equal(t, &transport.OTAImageSignRequest{
		Backend: "software", BoardID: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: []byte("post-quantum-data"),
	}, otaImageSignRequest(&pb.SignOTAImageRequest{
		Backend: "software", BoardId: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: []byte("post-quantum-data"),
	}))

	gotPublicKey := otaImagePublicKeyResponse(&transport.OTAImagePublicKeyResponse{
		KeyID: "ota-image-cm4", BoardID: "cm4", Version: 7,
		Raw: []byte("raw"), COSEKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCOSEKey: []byte("post-quantum-cose-key"),
	})
	assert.True(t, proto.Equal(&pb.OTAImagePublicKeyResponse{
		KeyId: "ota-image-cm4", BoardId: "cm4", Version: 7,
		Raw: []byte("raw"), CoseKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCoseKey: []byte("post-quantum-cose-key"),
	}, gotPublicKey), "got %v", gotPublicKey)
	gotSignature := otaImageSignResponse(&transport.OTAImageSignResponse{
		Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
		Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
	})
	assert.True(t, proto.Equal(&pb.OTAImageSignResponse{
		Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
		Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
	}, gotSignature), "got %v", gotSignature)

	s, _ := crossTenantService(t)
	ctx := tenantCtx(crossTenantA)
	_, err := s.CreateOTAImageKey(ctx, &pb.OTAImageKeyRequest{BoardId: otaTestBoard, Backend: crossTenantSource})
	require.NoError(t, err)
	for name, req := range map[string]*pb.OTAImageKeyRequest{
		"algorithm":            {Algorithm: "ECDSA-SHA256+HSS-LMS"},
		"post_quantum_backend": {PostQuantumBackend: &pqBackend},
		"hss_levels":           {HssLevels: &levels},
		"lms_type":             {LmsType: &lmsType},
		"lmots_type":           {LmotsType: &lmotsType},

		"empty post_quantum_backend": {PostQuantumBackend: &emptyText},
		"zero hss_levels":            {HssLevels: &zeroLevels},
		"empty lms_type":             {LmsType: &emptyText},
		"empty lmots_type":           {LmotsType: &emptyText},
	} {
		t.Run(name, func(t *testing.T) {
			req.Backend, req.BoardId = crossTenantSource, "new-board"
			_, err := s.CreateOTAImageKey(ctx, req)
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "create: %v", err)
			req.BoardId = otaTestBoard
			_, err = s.RotateOTAImageKey(ctx, req)
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "rotate: %v", err)
			_, err = s.ExportOTAImagePublicKey(ctx, req)
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "export: %v", err)
		})
	}
	for _, data := range [][]byte{[]byte("image"), {}} {
		_, err = s.SignOTAImage(ctx, &pb.SignOTAImageRequest{
			BoardId: otaTestBoard, Backend: crossTenantSource, Data: []byte("image"), PostQuantumData: data,
		})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "sign: %v", err)
	}
}
