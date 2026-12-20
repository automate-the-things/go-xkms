// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.

package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newCatchAllMCPServer starts a JSON-RPC mock that returns a valid empty
// result for every method. The health method returns {"status":"ok"}.
func newCatchAllMCPServer(t *testing.T) (string, func()) {
	t.Helper()
	admin := &pb.UserInfo{Id: 1, Username: "admin", DisplayName: "Admin", Roles: []string{"admin"}, Enabled: true}
	return startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		switch req.Method {
		case "health":
			d, _ := json.Marshal(map[string]string{"status": "ok", "version": "1.0.0"})
			return jsonrpcResponse{Result: d}
		case "ListBackends":
			return jsonrpcResponse{Result: json.RawMessage(`{"backends":[{"name":"software","type":"software"}]}`)}
		case "GetBackendInfo":
			return jsonrpcResponse{Result: json.RawMessage(`{"backend":{"name":"software","type":"software"}}`)}
		case "GenerateKey":
			return protoResult(&pb.GenerateKeyResponse{KeyId: "gen-key", KeyType: "ECDSA"})
		case "GetKey":
			var in pb.GetKeyRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(&pb.GetKeyResponse{Key: &pb.KeyInfo{KeyId: in.GetKeyId(), KeyType: "ECDSA"}})
		case "Sign":
			return protoResult(&pb.SignResponse{Signature: []byte("sig")})
		case "Verify":
			return protoResult(&pb.VerifyResponse{Valid: true})
		case "CertExists":
			return protoResult(&pb.CertExistsResponse{Exists: true})
		case "CanSeal":
			return protoResult(&pb.CanSealResponse{CanSeal: true})
		case "GetTLSCertificate":
			return protoResult(&pb.GetTLSCertificateResponse{CertPem: "cert-pem", CertChainPem: []string{"chain1"}})
		case "PasswordGet":
			var in pb.PasswordGetRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(&pb.PasswordGetResponse{Entry: &pb.PasswordEntry{Id: in.GetId(), Name: "db"}})
		case "ListUsers":
			return protoResult(&pb.ListUsersResponse{Users: []*pb.UserInfo{admin}})
		case "GetUser":
			return protoResult(&pb.UserResponse{User: admin})
		case "SealStorePut", "SealStoreDelete", "SealStoreReseal":
			return protoResult(&pb.SealStorePutResponse{Name: "db-password"})
		case "SealStoreGet":
			return protoResult(&pb.SealStoreGetResponse{Name: "db-password", Secret: []byte("s3cret")})
		case "SealStoreList":
			return protoResult(&pb.SealStoreListResponse{Names: []string{"db-password"}})
		case "SealStoreStatus":
			return protoResult(&pb.SealStoreStatusResponse{Available: true, SealerId: "tpm2", SecretCount: 1, SecretNames: []string{"db-password"}})
		case "ListKeyVersions":
			var in pb.ListKeyVersionsRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(&pb.ListKeyVersionsResponse{
				KeyId: in.GetKeyId(), Backend: in.GetBackend(), CurrentVersion: 2, Total: 2,
				Versions: []*pb.KeyVersionInfo{{Version: 1, Status: "disabled"}, {Version: 2, Status: "enabled", Current: true}},
			})
		case "RetireKeyVersion":
			var in pb.RetireKeyVersionRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(&pb.RetireKeyVersionResponse{KeyId: in.GetKeyId(), Version: in.GetVersion(), Status: "retired", Changed: true})
		case "RotateScopeKeys":
			return protoResult(&pb.RotateScopeKeysResponse{
				TenantId: "acme", Rotated: 1,
				Results: []*pb.KeyRotationResult{{Backend: "software", KeyId: "signer", KeyVersion: 3}},
			})
		case "TPMPolicyGet":
			var in pb.TPMPolicyRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(pbconv.TPMPolicyToProto(&transport.TPMPolicy{
				Name: in.GetName(), TenantID: in.GetTenantId(), Approved: true,
				Branches: []transport.TPMPolicyBranch{transport.TPMPolicyPCRBranch("sha256", []uint{7})},
			}))
		case "TenantVTPMStatus":
			var in pb.TenantVTPMRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(&pb.TenantVTPMStatusResponse{TenantId: in.GetTenantId(), Running: true})
		case "BootstrapListenerKeys":
			return protoResult(&pb.BootstrapListenerKeysResponse{NoisePublicKey: "aa"})
		case "OIDCCredentialGet":
			var ref pb.OIDCCredentialRef
			if err := protoParams(req, &ref); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(&pb.OIDCCredential{Ref: &ref, Status: string(transport.OIDCCredentialStatusActive)})
		case "OIDCCredentialGetAccessToken":
			var ref pb.OIDCCredentialRef
			if err := protoParams(req, &ref); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			return protoResult(&pb.OIDCAccessToken{AccessToken: "at-" + ref.GetOwner(), TokenType: "Bearer"})
		default:
			// Every other tool answers its empty reply.
			return jsonrpcResponse{Result: json.RawMessage(`{}`)}
		}
	})
}

// --- Key Service ---

func TestListBackends_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ListBackends(context.Background())
	require.NoError(t, err)
	assert.Len(t, resp.Backends, 1)
}

func TestGetBackend_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetBackend(context.Background(), "software")
	require.NoError(t, err)
	assert.Equal(t, "software", resp.ID)
}

func TestGenerateKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "k1", KeyType: "ECDSA", Algorithm: "ECDSA",
	})
	require.NoError(t, err)
	assert.Equal(t, "gen-key", resp.KeyID)
}

func TestListKeys_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ListKeys(context.Background(), "software")
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGetKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetKey(context.Background(), "software", "k1")
	require.NoError(t, err)
	assert.Equal(t, "k1", resp.KeyID)
}

func TestDeleteKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.DeleteKey(context.Background(), "software", "k1")
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestSign_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.Sign(context.Background(), &transport.SignRequest{
		Backend: "software", KeyID: "k1", Data: []byte("data"),
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestVerify_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.Verify(context.Background(), &transport.VerifyRequest{
		Backend: "software", KeyID: "k1", Data: []byte("data"), Signature: []byte("sig"),
	})
	require.NoError(t, err)
	assert.True(t, resp.Valid)
}

func TestEncrypt_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.Encrypt(context.Background(), &transport.EncryptRequest{
		Backend: "software", KeyID: "k1", Plaintext: []byte("secret"),
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestDecrypt_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.Decrypt(context.Background(), &transport.DecryptRequest{
		Backend: "software", KeyID: "k1", Ciphertext: []byte("enc"),
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestEncryptAsym_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.EncryptAsym(context.Background(), &transport.EncryptAsymRequest{
		Backend: "software", KeyID: "k1", Plaintext: []byte("data"),
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestDeriveKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.DeriveKey(context.Background(), &transport.DeriveKeyRequest{
		Backend: "software", Algorithm: "HKDF",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestDeriveKeyECDH_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.DeriveKeyECDH(context.Background(), &transport.DeriveKeyECDHRequest{
		Backend: "software", KeyID: "k1",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestAttestKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.AttestKey(context.Background(), &transport.AttestKeyRequest{
		Backend: "software", KeyID: "k1",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

// --- Certificate Service ---

func TestGetCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetCertificate(context.Background(), "software", "k1")
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestSaveCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.SaveCertificate(context.Background(), &transport.SaveCertificateRequest{
		Backend: "software", KeyID: "k1",
	})
	assert.NoError(t, err)
}

func TestDeleteCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.DeleteCertificate(context.Background(), "software", "k1")
	assert.NoError(t, err)
}

func TestCertificateExists_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	exists, err := tr.CertificateExists(context.Background(), "software", "k1")
	require.NoError(t, err)
	assert.True(t, exists)
}

func TestImportKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ImportKey(context.Background(), &transport.ImportKeyRequest{Backend: "software"})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestExportKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ExportKey(context.Background(), &transport.ExportKeyRequest{
		Backend: "software", KeyID: "k1",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestRotateKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.RotateKey(context.Background(), &transport.RotateKeyRequest{
		Backend: "software", KeyID: "k1",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGetImportParameters_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetImportParameters(context.Background(), &transport.GetImportParametersRequest{Backend: "software"})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestWrapKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.WrapKey(context.Background(), &transport.WrapKeyRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestUnwrapKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.UnwrapKey(context.Background(), &transport.UnwrapKeyRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestWrapKeyByID_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestUnwrapKeyByID_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.UnwrapKeyByID(context.Background(), &transport.UnwrapKeyByIDRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestExportKeyMaterial_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ExportKeyMaterial(context.Background(), &transport.ExportKeyMaterialRequest{
		Backend: "software", KeyID: "k1",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestCopyKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.CopyKey(context.Background(), &transport.CopyKeyRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestListCertificates_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ListCertificates(context.Background(), "software")
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestSaveCertificateChain_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.SaveCertificateChain(context.Background(), &transport.SaveCertificateChainRequest{
		Backend: "software", KeyID: "k1",
	})
	assert.NoError(t, err)
}

func TestGetCertificateChain_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetCertificateChain(context.Background(), "software", "k1")
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGetTLSCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetTLSCertificate(context.Background(), "software", "k1")
	require.NoError(t, err)
	assert.Equal(t, "cert-pem", resp.CertificatePEM)
	// The chain travels as a list of PEM strings, one per entry
	// (go-xkms#656).
	require.Len(t, resp.ChainPEM, 1)
	assert.Equal(t, "chain1", resp.ChainPEM[0])
}

// --- Seal Service ---

func TestSeal_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.Seal(context.Background(), &transport.SealRequest{
		Backend: "software", Data: []byte("secret"),
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestUnseal_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.Unseal(context.Background(), &transport.UnsealRequest{
		Backend: "software", Ciphertext: []byte("sealed"),
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestCanSeal_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.CanSeal(context.Background(), "software")
	require.NoError(t, err)
	assert.True(t, resp.CanSeal)
}

// --- WebAuthn (excluded by design, issue #193) ---

func TestBeginRegistration_ExcludedByDesign(t *testing.T) {
	_, err := (&Transport{}).BeginRegistration(context.Background(), &transport.BeginRegistrationRequest{})
	assert.ErrorIs(t, err, ErrIdentityCeremonyExcluded)
}

func TestFinishRegistration_ExcludedByDesign(t *testing.T) {
	_, err := (&Transport{}).FinishRegistration(context.Background(), &transport.FinishRegistrationRequest{})
	assert.ErrorIs(t, err, ErrIdentityCeremonyExcluded)
}

func TestBeginAuthentication_ExcludedByDesign(t *testing.T) {
	_, err := (&Transport{}).BeginAuthentication(context.Background(), &transport.BeginAuthenticationRequest{})
	assert.ErrorIs(t, err, ErrIdentityCeremonyExcluded)
}

func TestFinishAuthentication_ExcludedByDesign(t *testing.T) {
	_, err := (&Transport{}).FinishAuthentication(context.Background(), &transport.FinishAuthenticationRequest{})
	assert.ErrorIs(t, err, ErrIdentityCeremonyExcluded)
}

// --- CA Service ---

func TestGetCABundle_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetCABundle(context.Background(), &transport.GetCABundleRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGetCACertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetCACertificate(context.Background(), &transport.GetCACertificateRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestSignCSR_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.SignCSR(context.Background(), &transport.SignCSRRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestIssueCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.IssueCertificate(context.Background(), &transport.IssueCertificateRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestRevokeCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.RevokeCertificate(context.Background(), &transport.RevokeCertificateRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGenerateCRL_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GenerateCRL(context.Background(), &transport.GenerateCRLRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestIsRevoked_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.IsRevoked(context.Background(), &transport.IsRevokedRequest{SerialNumber: "123"})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

// --- TCG CA ---

func TestIssueEKCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.IssueEKCertificate(context.Background(), &transport.IssueEKCertificateRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestIssueAKCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.IssueAKCertificate(context.Background(), &transport.IssueAKCertificateRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestSignTCGCSR_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.SignTCGCSR(context.Background(), &transport.SignTCGCSRRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestEnrollDevice_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.EnrollDevice(context.Background(), &transport.EnrollDeviceRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

// --- PIV ---

func TestListPIVSlots_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ListPIVSlots(context.Background(), &transport.ListPIVSlotsRequest{Backend: "software"})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGetPIVCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetPIVCertificate(context.Background(), &transport.GetPIVCertificateRequest{
		Backend: "software", Slot: "9a",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestStorePIVCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.StorePIVCertificate(context.Background(), &transport.StorePIVCertificateRequest{
		Backend: "software", Slot: "9a",
	})
	assert.NoError(t, err)
}

func TestDeletePIVCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.DeletePIVCertificate(context.Background(), &transport.DeletePIVCertificateRequest{
		Backend: "software", Slot: "9a",
	})
	assert.NoError(t, err)
}

func TestGeneratePIVKey_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GeneratePIVKey(context.Background(), &transport.GeneratePIVKeyRequest{
		Backend: "software", Slot: "9a",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestImportPIVCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.ImportPIVCertificate(context.Background(), &transport.StorePIVCertificateRequest{
		Backend: "software", Slot: "9a",
	})
	assert.NoError(t, err)
}

func TestExportPIVCertificate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ExportPIVCertificate(context.Background(), &transport.GetPIVCertificateRequest{
		Backend: "software", Slot: "9a",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGeneratePIVCSR_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GeneratePIVCSR(context.Background(), &transport.GeneratePIVCSRRequest{
		Backend: "software", Slot: "9a",
	})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

// --- Barrier Service ---

// --- PIN Service ---

func TestSetSOPIN_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.SetSOPIN(context.Background(), &transport.SetSOPINRequest{})
	assert.NoError(t, err)
}

func TestSetUserPIN_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.SetUserPIN(context.Background(), &transport.SetUserPINRequest{})
	assert.NoError(t, err)
}

func TestChangeSOPIN_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.ChangeSOPIN(context.Background(), &transport.ChangeSOPINRequest{})
	assert.NoError(t, err)
}

func TestChangeUserPIN_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.ChangeUserPIN(context.Background(), &transport.ChangeUserPINRequest{})
	assert.NoError(t, err)
}

func TestVerifySOPIN_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.VerifySOPIN(context.Background(), &transport.VerifySOPINRequest{})
	assert.NoError(t, err)
}

func TestVerifyUserPIN_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.VerifyUserPIN(context.Background(), &transport.VerifyUserPINRequest{})
	assert.NoError(t, err)
}

func TestGetLockoutStatus_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetLockoutStatus(context.Background())
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestResetLockout_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.ResetLockout(context.Background(), &transport.ResetLockoutRequest{})
	assert.NoError(t, err)
}

// --- Password Service ---

func TestPasswordAdd_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.PasswordAdd(context.Background(), &transport.PasswordAddRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestPasswordGet_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.PasswordGet(context.Background(), &transport.PasswordGetRequest{ID: "pw1"})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestPasswordList_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.PasswordList(context.Background(), &transport.PasswordListRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestPasswordUpdate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.PasswordUpdate(context.Background(), &transport.PasswordUpdateRequest{ID: "pw1"})
	assert.NoError(t, err)
}

func TestPasswordDelete_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.PasswordDelete(context.Background(), &transport.PasswordDeleteRequest{ID: "pw1"})
	assert.NoError(t, err)
}

func TestPasswordStoreUnlock_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.PasswordStoreUnlock(context.Background(), &transport.PasswordStoreUnlockRequest{})
	assert.NoError(t, err)
}

func TestPasswordStoreLock_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.PasswordStoreLock(context.Background())
	assert.NoError(t, err)
}

func TestPasswordStoreStatus_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.PasswordStoreStatus(context.Background())
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestPasswordStoreSetAccessMode_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.PasswordStoreSetAccessMode(context.Background(), &transport.PasswordStoreSetAccessModeRequest{})
	assert.NoError(t, err)
}

func TestPasswordGenerate_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.PasswordGenerate(context.Background(), &transport.PasswordGenerateRequest{})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

// --- SealStore ---

func TestSealStore_RoundTrip(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	ctx := context.Background()

	require.NoError(t, tr.SealStorePut(ctx, &transport.SealStorePutRequest{Name: "db-password", Secret: []byte("s3cret")}))

	getResp, err := tr.SealStoreGet(ctx, &transport.SealStoreGetRequest{Name: "db-password"})
	require.NoError(t, err)
	assert.Equal(t, "db-password", getResp.Name)
	assert.Equal(t, []byte("s3cret"), getResp.Secret)

	listResp, err := tr.SealStoreList(ctx)
	require.NoError(t, err)
	assert.Contains(t, listResp.Names, "db-password")

	require.NoError(t, tr.SealStoreReseal(ctx, &transport.SealStoreResealRequest{Name: "db-password"}))

	statusResp, err := tr.SealStoreStatus(ctx)
	require.NoError(t, err)
	assert.True(t, statusResp.Available)

	require.NoError(t, tr.SealStoreDelete(ctx, &transport.SealStoreDeleteRequest{Name: "db-password"}))
}

func TestSealStorePut_NotConnected(t *testing.T) {
	err := (&Transport{}).SealStorePut(context.Background(), &transport.SealStorePutRequest{})
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestSealStoreGet_NotConnected(t *testing.T) {
	_, err := (&Transport{}).SealStoreGet(context.Background(), &transport.SealStoreGetRequest{})
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestSealStoreDelete_NotConnected(t *testing.T) {
	err := (&Transport{}).SealStoreDelete(context.Background(), &transport.SealStoreDeleteRequest{})
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestSealStoreList_NotConnected(t *testing.T) {
	_, err := (&Transport{}).SealStoreList(context.Background())
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestSealStoreReseal_NotConnected(t *testing.T) {
	err := (&Transport{}).SealStoreReseal(context.Background(), &transport.SealStoreResealRequest{})
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestSealStoreStatus_NotConnected(t *testing.T) {
	_, err := (&Transport{}).SealStoreStatus(context.Background())
	assert.ErrorIs(t, err, ErrNotConnected)
}

// --- User ---

func TestCreateUser_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.CreateUser(context.Background(), &transport.CreateUserRequest{Username: "alice", Email: "alice@example.com"})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestCreateUser_NotConnected(t *testing.T) {
	_, err := (&Transport{}).CreateUser(context.Background(), &transport.CreateUserRequest{})
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestListUsers_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ListUsers(context.Background())
	require.NoError(t, err)
	require.Len(t, resp.Users, 1)
	assert.Equal(t, "admin", resp.Users[0].Username)
}

func TestListUsers_NotConnected(t *testing.T) {
	_, err := (&Transport{}).ListUsers(context.Background())
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestGetUser_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetUser(context.Background(), "admin")
	require.NoError(t, err)
	assert.Equal(t, "admin", resp.User.Username)
}

func TestGetUser_NotConnected(t *testing.T) {
	_, err := (&Transport{}).GetUser(context.Background(), "admin")
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestDeleteUser_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.DeleteUser(context.Background(), "admin")
	assert.NoError(t, err)
}

func TestDeleteUser_NotConnected(t *testing.T) {
	err := (&Transport{}).DeleteUser(context.Background(), "admin")
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestEnableUser_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.EnableUser(context.Background(), "admin")
	assert.NoError(t, err)
}

func TestEnableUser_NotConnected(t *testing.T) {
	err := (&Transport{}).EnableUser(context.Background(), "admin")
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestDisableUser_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.DisableUser(context.Background(), "admin")
	assert.NoError(t, err)
}

func TestDisableUser_NotConnected(t *testing.T) {
	err := (&Transport{}).DisableUser(context.Background(), "admin")
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestBindUserCert_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.BindUserCert(context.Background(), "admin", "abcd1234", 1234567890)
	assert.NoError(t, err)
}

func TestBindUserCert_NotConnected(t *testing.T) {
	err := (&Transport{}).BindUserCert(context.Background(), "admin", "abcd1234", 1234567890)
	assert.ErrorIs(t, err, ErrNotConnected)
}

func TestListUserCredentials_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ListUserCredentials(context.Background(), "admin")
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestListUserCredentials_NotConnected(t *testing.T) {
	_, err := (&Transport{}).ListUserCredentials(context.Background(), "admin")
	assert.ErrorIs(t, err, ErrNotConnected)
}

// --- Init Ceremony ---

// --- Credentials ---

// TestSubmitCredential_Connected proves a connected session is refused
// credential submission: KeystoreService has no RPC for it, so xkmsd serves
// no tool for it over MCP, and the verb calls none (the catch-all server
// would have answered any tool with success).
func TestSubmitCredential_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.SubmitCredential(context.Background(), &transport.CredentialSubmitRequest{Name: "pin", Value: "c2VjcmV0"})
	require.ErrorIs(t, err, ErrNotSupported)
	assert.Nil(t, resp)
}

func TestGetCredentialStrategy_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetCredentialStrategy(context.Background())
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

// --- Custodian & Shares & Tenants ---

func TestCreateTenant_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.CreateTenant(context.Background(), &transport.CreateTenantRequest{Name: "Test"})
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestGetTenant_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetTenant(context.Background(), "t1")
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestListTenants_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.ListTenants(context.Background())
	require.NoError(t, err)
	assert.NotNil(t, resp)
}

func TestDeleteTenant_Connected(t *testing.T) {
	addr, cleanup := newCatchAllMCPServer(t)
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	err := tr.DeleteTenant(context.Background(), "t1")
	assert.NoError(t, err)
}
