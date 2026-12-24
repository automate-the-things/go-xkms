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

// Package embedded provides an embedded (in-process) transport implementation
// for the xkms SDK. This transport makes direct function calls without
// any network overhead.
//
// # Init ceremony gate decision (pkg/api/initgate)
//
// The embedded transport deliberately carries NO pre-operational init
// ceremony authentication gate, unlike REST, QUIC and MCP. It is inherently
// operator-local: the constructor is handed the live *xkms.XKMSService by
// the composition root inside the daemon's own process, so possession of the
// service object IS the authorization — the same trust model as `xkmsd init`
// running in-process before any listener exists. No authentication layer
// exists on this path for ANY operation (key ops included, which are far
// more sensitive than ceremony status), so a ceremony-only exemption gate
// would assert nothing: there is no authentication here to be exempt FROM.
// An attacker who can construct this transport already executes arbitrary
// code inside the daemon process. See pkg/api/initgate for the canonical
// table the wire transports derive their gates from.
package embedded

import (
	"context"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// localCaller marks a call through this transport as a trusted in-process
// one, so a key use it makes is audited under auth.LocalServiceSubject when
// the caller bound no identity of its own.
func localCaller(ctx context.Context) context.Context {
	return auth.WithLocalCaller(ctx)
}

var (
	// ErrNilService is returned when a nil service is provided.
	ErrNilService = errors.New("xkms service is required")
	// ErrNotConnected is returned when the client is not connected.
	ErrNotConnected = errors.New("client not connected")
)

// Transport implements the transport.Client interface using direct in-process calls.
// This provides the fastest possible access with no network overhead.
type Transport struct {
	config    *transport.Config
	service   XKMSServicer
	connected bool
}

// New creates a new embedded transport with the given service.
func New(service XKMSServicer, opts ...transport.Option) (*Transport, error) {
	if service == nil {
		return nil, ErrNilService
	}

	cfg := transport.DefaultConfig()
	if err := transport.ApplyOptions(cfg, opts...); err != nil {
		return nil, err
	}

	return &Transport{
		config:    cfg,
		service:   service,
		connected: true,
	}, nil
}

// NewWithConfig creates a new embedded transport with the given configuration.
// Note: The service must be provided separately via SetService.
func NewWithConfig(cfg *transport.Config) (*Transport, error) {
	if cfg == nil {
		cfg = transport.DefaultConfig()
	}

	return &Transport{
		config:    cfg,
		connected: false, // Not connected until service is set
	}, nil
}

// NewWithService creates a new embedded transport with the given service using default configuration.
// This is a convenience function that combines New with default options.
func NewWithService(service XKMSServicer) (*Transport, error) {
	return New(service)
}

// SetService sets the service for the embedded transport.
func (t *Transport) SetService(service XKMSServicer) error {
	if service == nil {
		return ErrNilService
	}
	t.service = service
	t.connected = true
	return nil
}

// Service returns the underlying service.
func (t *Transport) Service() XKMSServicer {
	return t.service
}

// Connect is a no-op for embedded transport (already connected if service is set).
func (t *Transport) Connect(ctx context.Context) error {
	if t.service == nil {
		return ErrNilService
	}
	t.connected = true
	return nil
}

// Close is a no-op for embedded transport.
func (t *Transport) Close() error {
	t.connected = false
	return nil
}

// Config returns the transport configuration.
func (t *Transport) Config() *transport.Config {
	return t.config
}

// Health checks the health of the service.
func (t *Transport) Health(ctx context.Context) (*transport.HealthResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	status, version, err := t.service.Health(localCaller(ctx))
	if err != nil {
		return nil, err
	}
	return &transport.HealthResponse{
		Status:  status,
		Version: version,
	}, nil
}

// ListBackends returns a list of available backends.
func (t *Transport) ListBackends(ctx context.Context, opts ...transport.ListOption) (*transport.ListBackendsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	backends, err := t.service.ListBackends(localCaller(ctx), opts...)
	if err != nil {
		return nil, err
	}
	return &transport.ListBackendsResponse{
		Backends: backends,
	}, nil
}

// GetBackend returns information about a specific backend.
func (t *Transport) GetBackend(ctx context.Context, backendID string) (*transport.BackendInfo, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetBackend(localCaller(ctx), backendID)
}

// Algorithms reports the algorithms this build supports.
func (t *Transport) Algorithms(ctx context.Context) (*transport.AlgorithmsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.Algorithms(localCaller(ctx))
}

// GenerateKey generates a new key.
func (t *Transport) GenerateKey(ctx context.Context, req *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GenerateKey(localCaller(ctx), req)
}

// ListKeys returns a list of keys in the specified backend.
func (t *Transport) ListKeys(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListKeysResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListKeys(localCaller(ctx), backend, opts...)
}

// GetKey returns information about a specific key.
func (t *Transport) GetKey(ctx context.Context, backend, keyID string) (*transport.GetKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetKey(localCaller(ctx), backend, keyID)
}

// DeleteKey deletes a key.
func (t *Transport) DeleteKey(ctx context.Context, backend, keyID string) (*transport.DeleteKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	err := t.service.DeleteKey(localCaller(ctx), backend, keyID)
	if err != nil {
		return nil, err
	}
	return &transport.DeleteKeyResponse{
		Success: true,
		Message: "Key deleted successfully",
	}, nil
}

// Sign signs data with the specified key.
func (t *Transport) Sign(ctx context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.Sign(localCaller(ctx), req)
}

// Verify verifies a signature.
func (t *Transport) Verify(ctx context.Context, req *transport.VerifyRequest) (*transport.VerifyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.Verify(localCaller(ctx), req)
}

// Encrypt encrypts data with the specified key.
func (t *Transport) Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.Encrypt(localCaller(ctx), req)
}

// Decrypt decrypts data with the specified key.
func (t *Transport) Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.Decrypt(localCaller(ctx), req)
}

// EncryptAsym encrypts data with RSA public key (asymmetric encryption).
func (t *Transport) EncryptAsym(ctx context.Context, req *transport.EncryptAsymRequest) (*transport.EncryptAsymResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.EncryptAsym(localCaller(ctx), req)
}

// DeriveKey derives a key using the specified algorithm and parameters.
func (t *Transport) DeriveKey(ctx context.Context, req *transport.DeriveKeyRequest) (*transport.DeriveKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.DeriveKey(localCaller(ctx), req)
}

// GetCertificate returns the certificate for a key.
func (t *Transport) GetCertificate(ctx context.Context, backend, keyID string) (*transport.GetCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetCertificate(localCaller(ctx), backend, keyID)
}

// SaveCertificate saves a certificate for a key.
func (t *Transport) SaveCertificate(ctx context.Context, req *transport.SaveCertificateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.SaveCertificate(localCaller(ctx), req)
}

// DeleteCertificate deletes a certificate.
func (t *Transport) DeleteCertificate(ctx context.Context, backend, keyID string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.DeleteCertificate(localCaller(ctx), backend, keyID)
}

// CertificateExists checks if a certificate exists for a key.
func (t *Transport) CertificateExists(ctx context.Context, backend, keyID string) (bool, error) {
	if !t.connected {
		return false, ErrNotConnected
	}
	return t.service.CertificateExists(localCaller(ctx), backend, keyID)
}

// ImportKey imports a key.
func (t *Transport) ImportKey(ctx context.Context, req *transport.ImportKeyRequest) (*transport.ImportKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ImportKey(localCaller(ctx), req)
}

// ExportKey exports a key.
func (t *Transport) ExportKey(ctx context.Context, req *transport.ExportKeyRequest) (*transport.ExportKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ExportKey(localCaller(ctx), req)
}

// RotateKey rotates a key.
func (t *Transport) RotateKey(ctx context.Context, req *transport.RotateKeyRequest) (*transport.RotateKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.RotateKey(localCaller(ctx), req)
}

// CreateOTAImageKey creates the ES256 OTA image-signing key of one
// trusted-firmware board.
func (t *Transport) CreateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.GenerateKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.CreateOTAImageKey(localCaller(ctx), req)
}

// RotateOTAImageKey creates the next version of a board's OTA image-signing
// key and makes it current.
func (t *Transport) RotateOTAImageKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.RotateKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.RotateOTAImageKey(localCaller(ctx), req)
}

// ExportOTAImagePublicKey returns the public half of a board's current OTA
// image-signing key.
func (t *Transport) ExportOTAImagePublicKey(ctx context.Context, req *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ExportOTAImagePublicKey(localCaller(ctx), req)
}

// SignOTAImage signs an OTA image with the current version of its board's
// key, which the response's KeyVersion names.
func (t *Transport) SignOTAImage(ctx context.Context, req *transport.OTAImageSignRequest) (*transport.SignResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SignOTAImage(localCaller(ctx), req)
}

// GetImportParameters gets the parameters needed to import a key.
func (t *Transport) GetImportParameters(ctx context.Context, req *transport.GetImportParametersRequest) (*transport.GetImportParametersResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetImportParameters(localCaller(ctx), req)
}

// WrapKey wraps key material for secure transport.
func (t *Transport) WrapKey(ctx context.Context, req *transport.WrapKeyRequest) (*transport.WrapKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.WrapKey(localCaller(ctx), req)
}

// UnwrapKey unwraps key material.
func (t *Transport) UnwrapKey(ctx context.Context, req *transport.UnwrapKeyRequest) (*transport.UnwrapKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.UnwrapKey(localCaller(ctx), req)
}

// CopyKey copies a key from one backend to another.
func (t *Transport) CopyKey(ctx context.Context, req *transport.CopyKeyRequest) (*transport.CopyKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.CopyKey(localCaller(ctx), req)
}

// ListCertificates lists all certificates in the specified backend.
func (t *Transport) ListCertificates(ctx context.Context, backend string, opts ...transport.ListOption) (*transport.ListCertificatesResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListCertificates(localCaller(ctx), backend, opts...)
}

// SaveCertificateChain saves a certificate chain for a key.
func (t *Transport) SaveCertificateChain(ctx context.Context, req *transport.SaveCertificateChainRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.SaveCertificateChain(localCaller(ctx), req)
}

// GetCertificateChain returns the certificate chain for a key.
func (t *Transport) GetCertificateChain(ctx context.Context, backend, keyID string) (*transport.GetCertificateChainResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetCertificateChain(localCaller(ctx), backend, keyID)
}

// GetTLSCertificate returns the TLS certificate bundle for a key.
func (t *Transport) GetTLSCertificate(ctx context.Context, backend, keyID string) (*transport.GetTLSCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetTLSCertificate(localCaller(ctx), backend, keyID)
}

// Seal seals data using the backend's sealing mechanism.
func (t *Transport) Seal(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.Seal(localCaller(ctx), req)
}

// Unseal unseals previously sealed data.
func (t *Transport) Unseal(ctx context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.Unseal(localCaller(ctx), req)
}

// CanSeal checks if the backend supports sealing operations.
func (t *Transport) CanSeal(ctx context.Context, backend string) (*transport.CanSealResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.CanSeal(localCaller(ctx), backend)
}

// AttestKey requests key attestation from a backend, proving the key
// is stored in hardware (TPM2, Android TEE/StrongBox, etc.).
func (t *Transport) AttestKey(ctx context.Context, req *transport.AttestKeyRequest) (*transport.AttestKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.AttestKey(localCaller(ctx), req)
}

// BeginRegistration begins a WebAuthn registration flow.
func (t *Transport) BeginRegistration(ctx context.Context, req *transport.BeginRegistrationRequest) (*transport.BeginRegistrationResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.BeginRegistration(localCaller(ctx), req)
}

// FinishRegistration completes a WebAuthn registration flow.
func (t *Transport) FinishRegistration(ctx context.Context, req *transport.FinishRegistrationRequest) (*transport.FinishRegistrationResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.FinishRegistration(localCaller(ctx), req)
}

// BeginAuthentication begins a WebAuthn authentication flow.
func (t *Transport) BeginAuthentication(ctx context.Context, req *transport.BeginAuthenticationRequest) (*transport.BeginAuthenticationResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.BeginAuthentication(localCaller(ctx), req)
}

// FinishAuthentication completes a WebAuthn authentication flow.
func (t *Transport) FinishAuthentication(ctx context.Context, req *transport.FinishAuthenticationRequest) (*transport.FinishAuthenticationResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.FinishAuthentication(localCaller(ctx), req)
}

// Invitation redemption (go-xkms#1294 part B): how an account CreateUser
// provisioned with zero credentials enrolls its first one. Delegates
// straight to the in-process XKMSService, exactly like every other method
// on this transport.

// GetInvite resolves a still-usable invitation's metadata without consuming it.
func (t *Transport) GetInvite(ctx context.Context, req *transport.GetInviteRequest) (*transport.GetInviteResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetInvite(localCaller(ctx), req)
}

// BeginInviteRegistration opens the invite-authorized WebAuthn registration ceremony.
func (t *Transport) BeginInviteRegistration(ctx context.Context, req *transport.BeginInviteRegistrationRequest) (*transport.BeginInviteRegistrationResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.BeginInviteRegistration(localCaller(ctx), req)
}

// FinishInviteRegistration completes the invite-authorized WebAuthn registration ceremony.
func (t *Transport) FinishInviteRegistration(ctx context.Context, req *transport.FinishInviteRegistrationRequest) (*transport.FinishInviteRegistrationResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.FinishInviteRegistration(localCaller(ctx), req)
}

// ActivateInvitePIV activates the account by verifying a presented PIV certificate.
func (t *Transport) ActivateInvitePIV(ctx context.Context, req *transport.ActivateInvitePIVRequest) (*transport.ActivateInvitePIVResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ActivateInvitePIV(localCaller(ctx), req)
}

// ExportKeyMaterial exports raw symmetric key bytes for extractable keys.
func (t *Transport) ExportKeyMaterial(ctx context.Context, req *transport.ExportKeyMaterialRequest) (*transport.ExportKeyMaterialResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ExportKeyMaterial(localCaller(ctx), req)
}

// WrapKeyByID wraps a target key using a wrapping key, both identified by key IDs.
func (t *Transport) WrapKeyByID(ctx context.Context, req *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.WrapKeyByID(localCaller(ctx), req)
}

// UnwrapKeyByID unwraps key material and imports it as a new key.
func (t *Transport) UnwrapKeyByID(ctx context.Context, req *transport.UnwrapKeyByIDRequest) (*transport.UnwrapKeyByIDResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.UnwrapKeyByID(localCaller(ctx), req)
}

// DeriveKeyECDH performs ECDH key agreement and derives a symmetric key.
func (t *Transport) DeriveKeyECDH(ctx context.Context, req *transport.DeriveKeyECDHRequest) (*transport.DeriveKeyECDHResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.DeriveKeyECDH(localCaller(ctx), req)
}

// GetCABundle retrieves the CA certificate bundle.
func (t *Transport) GetCABundle(ctx context.Context, req *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetCABundle(localCaller(ctx), req)
}

// GetCACertificate retrieves the CA certificate.
func (t *Transport) GetCACertificate(ctx context.Context, req *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetCACertificate(localCaller(ctx), req)
}

// SignCSR signs a certificate signing request.
func (t *Transport) SignCSR(ctx context.Context, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SignCSR(localCaller(ctx), req)
}

// IssueCertificate issues a new certificate.
func (t *Transport) IssueCertificate(ctx context.Context, req *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.IssueCertificate(localCaller(ctx), req)
}

// RevokeCertificate revokes a certificate.
func (t *Transport) RevokeCertificate(ctx context.Context, req *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.RevokeCertificate(localCaller(ctx), req)
}

// GenerateCRL generates a certificate revocation list.
func (t *Transport) GenerateCRL(ctx context.Context, req *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GenerateCRL(localCaller(ctx), req)
}

// OfflineSigningRequests lists the signing requests of the children of an
// offline root still waiting for their certificate, through the in-process
// service.
func (t *Transport) OfflineSigningRequests(ctx context.Context, req *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OfflineSigningRequests(ctx, req)
}

// ImportIssuedCA imports one CA certificate the offline root signed,
// through the in-process service.
func (t *Transport) ImportIssuedCA(ctx context.Context, req *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	if req == nil {
		return nil, transport.ErrInvalidRequest
	}
	return t.service.ImportIssuedCA(ctx, req)
}

// IsRevoked checks if a certificate is revoked.
func (t *Transport) IsRevoked(ctx context.Context, req *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.IsRevoked(localCaller(ctx), req)
}

// TCG CA Operations

// IssueEKCertificate issues an Endorsement Key certificate.
func (t *Transport) IssueEKCertificate(ctx context.Context, req *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.IssueEKCertificate(localCaller(ctx), req)
}

// IssueAKCertificate is disabled by owner ruling 2026 (#3013): the standalone
// AK certificate command issues without TPM-residency proof. It answers
// transport.ErrMethodNotFound at this boundary, whatever servicer is attached,
// so an injected XKMSServicer that still implements the method is never
// reached (#3140).
func (t *Transport) IssueAKCertificate(_ context.Context, _ *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	return nil, transport.ErrMethodNotFound
}

// SignTCGCSR signs a TCG-CSR-IDEVID.
func (t *Transport) SignTCGCSR(ctx context.Context, req *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SignTCGCSR(localCaller(ctx), req)
}

// EnrollDevice performs complete TCG device enrollment.
func (t *Transport) EnrollDevice(ctx context.Context, req *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.EnrollDevice(localCaller(ctx), req)
}

// CompleteDeviceEnrollment presents the activated secret for a pending
// enrollment and returns the IAK and IDevID certificates.
func (t *Transport) CompleteDeviceEnrollment(ctx context.Context, req *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.CompleteDeviceEnrollment(ctx, req)
}

// IssueLAKCertificate issues a Local Attestation Key certificate in the
// WebAuthn Level 2 §8.3.1 profile (go-xkms#715).
func (t *Transport) IssueLAKCertificate(ctx context.Context, req *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.IssueLAKCertificate(localCaller(ctx), req)
}

// ListPIVSlots returns the status of all PIV slots in the specified backend.
func (t *Transport) ListPIVSlots(ctx context.Context, req *transport.ListPIVSlotsRequest) (*transport.ListPIVSlotsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListPIVSlots(localCaller(ctx), req)
}

// GetPIVCertificate retrieves the certificate from a PIV slot.
func (t *Transport) GetPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetPIVCertificate(localCaller(ctx), req)
}

// StorePIVCertificate stores a certificate in a PIV slot.
func (t *Transport) StorePIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.StorePIVCertificate(localCaller(ctx), req)
}

// DeletePIVCertificate removes the certificate from a PIV slot.
func (t *Transport) DeletePIVCertificate(ctx context.Context, req *transport.DeletePIVCertificateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.DeletePIVCertificate(localCaller(ctx), req)
}

// GeneratePIVKey generates a new key pair in a PIV slot with a self-signed certificate.
func (t *Transport) GeneratePIVKey(ctx context.Context, req *transport.GeneratePIVKeyRequest) (*transport.GeneratePIVKeyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GeneratePIVKey(localCaller(ctx), req)
}

// ImportPIVCertificate imports a certificate into a PIV slot.
func (t *Transport) ImportPIVCertificate(ctx context.Context, req *transport.StorePIVCertificateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.ImportPIVCertificate(localCaller(ctx), req)
}

// ExportPIVCertificate exports the certificate from a PIV slot.
func (t *Transport) ExportPIVCertificate(ctx context.Context, req *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ExportPIVCertificate(localCaller(ctx), req)
}

// GeneratePIVCSR generates a certificate signing request for a PIV slot key.
func (t *Transport) GeneratePIVCSR(ctx context.Context, req *transport.GeneratePIVCSRRequest) (*transport.GeneratePIVCSRResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GeneratePIVCSR(localCaller(ctx), req)
}

// BootstrapListenerKeys returns the running trust-bootstrap listener's
// public static keys.
func (t *Transport) BootstrapListenerKeys(ctx context.Context) (*transport.BootstrapListenerKeysResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.BootstrapListenerKeys(localCaller(ctx))
}

// SetSOPIN sets the Security Officer PIN.
func (t *Transport) SetSOPIN(ctx context.Context, req *transport.SetSOPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.SetSOPIN(localCaller(ctx), req)
}

// SetUserPIN sets the user PIN.
func (t *Transport) SetUserPIN(ctx context.Context, req *transport.SetUserPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.SetUserPIN(localCaller(ctx), req)
}

// ChangeSOPIN changes the SO PIN.
func (t *Transport) ChangeSOPIN(ctx context.Context, req *transport.ChangeSOPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.ChangeSOPIN(localCaller(ctx), req)
}

// ChangeUserPIN changes the user PIN.
func (t *Transport) ChangeUserPIN(ctx context.Context, req *transport.ChangeUserPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.ChangeUserPIN(localCaller(ctx), req)
}

// VerifySOPIN verifies the SO PIN.
func (t *Transport) VerifySOPIN(ctx context.Context, req *transport.VerifySOPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.VerifySOPIN(localCaller(ctx), req)
}

// VerifyUserPIN verifies the user PIN.
func (t *Transport) VerifyUserPIN(ctx context.Context, req *transport.VerifyUserPINRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.VerifyUserPIN(localCaller(ctx), req)
}

// GetLockoutStatus returns the current PIN lockout status.
func (t *Transport) GetLockoutStatus(ctx context.Context) (*transport.LockoutStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetLockoutStatus(localCaller(ctx))
}

// ResetLockout resets the PIN lockout counter.
func (t *Transport) ResetLockout(ctx context.Context, req *transport.ResetLockoutRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.ResetLockout(localCaller(ctx), req)
}

// PasswordAdd adds a new static password.
func (t *Transport) PasswordAdd(ctx context.Context, req *transport.PasswordAddRequest) (*transport.PasswordAddResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordAdd(localCaller(ctx), req)
}

// PasswordGet retrieves a password entry.
func (t *Transport) PasswordGet(ctx context.Context, req *transport.PasswordGetRequest) (*transport.PasswordGetResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordGet(localCaller(ctx), req)
}

// PasswordList lists password entries.
func (t *Transport) PasswordList(ctx context.Context, req *transport.PasswordListRequest) (*transport.PasswordListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordList(localCaller(ctx), req)
}

// PasswordUpdate updates a password entry.
func (t *Transport) PasswordUpdate(ctx context.Context, req *transport.PasswordUpdateRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	_, err := t.service.PasswordUpdate(localCaller(ctx), req)
	return err
}

// PasswordDelete deletes a password entry.
func (t *Transport) PasswordDelete(ctx context.Context, req *transport.PasswordDeleteRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.PasswordDelete(localCaller(ctx), req)
}

// PasswordStoreUnlock unlocks the password store.
func (t *Transport) PasswordStoreUnlock(ctx context.Context, req *transport.PasswordStoreUnlockRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.PasswordStoreUnlock(localCaller(ctx), req)
}

// PasswordStoreLock locks the password store.
func (t *Transport) PasswordStoreLock(ctx context.Context) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.PasswordStoreLock(localCaller(ctx))
}

// PasswordStoreStatus returns the password store status.
func (t *Transport) PasswordStoreStatus(ctx context.Context) (*transport.PasswordStoreStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordStoreStatus(localCaller(ctx))
}

// PasswordStoreSetAccessMode sets the password store access mode.
func (t *Transport) PasswordStoreSetAccessMode(ctx context.Context, req *transport.PasswordStoreSetAccessModeRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.PasswordStoreSetAccessMode(localCaller(ctx), req)
}

// PasswordGenerate generates a random password.
func (t *Transport) PasswordGenerate(ctx context.Context, req *transport.PasswordGenerateRequest) (*transport.PasswordGenerateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordGenerate(localCaller(ctx), req)
}

// PasswordVaultStatus describes the caller's personal vault.
func (t *Transport) PasswordVaultStatus(ctx context.Context) (*transport.PasswordVaultStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordVaultStatus(localCaller(ctx))
}

// PasswordVaultEnroll enrolls a passphrase or passkey on the caller's vault.
func (t *Transport) PasswordVaultEnroll(ctx context.Context, req *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordVaultEnroll(localCaller(ctx), req)
}

// PasswordVaultRotate replaces the secret of one of the caller's factors.
func (t *Transport) PasswordVaultRotate(ctx context.Context, req *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordVaultRotate(localCaller(ctx), req)
}

// PasswordVaultRemoveFactor removes one of the caller's factors.
func (t *Transport) PasswordVaultRemoveFactor(ctx context.Context, req *transport.PasswordVaultRemoveFactorRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.PasswordVaultRemoveFactor(localCaller(ctx), req)
}

// PasswordVaultRecover uses the caller's recovery code to enroll a new factor.
func (t *Transport) PasswordVaultRecover(ctx context.Context, req *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PasswordVaultRecover(localCaller(ctx), req)
}

// SealStorePut stores a secret in the platform store.
func (t *Transport) SealStorePut(ctx context.Context, req *transport.SealStorePutRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.SealStorePut(localCaller(ctx), req)
}

// SealStoreGet retrieves a secret from the platform store.
func (t *Transport) SealStoreGet(ctx context.Context, req *transport.SealStoreGetRequest) (*transport.SealStoreGetResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SealStoreGet(localCaller(ctx), req)
}

// SealStoreDelete deletes a secret from the platform store.
func (t *Transport) SealStoreDelete(ctx context.Context, req *transport.SealStoreDeleteRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.SealStoreDelete(localCaller(ctx), req)
}

// SealStoreList lists all stored secret names.
func (t *Transport) SealStoreList(ctx context.Context) (*transport.SealStoreListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SealStoreList(localCaller(ctx))
}

// SealStoreReseal reseals a secret with the current sealing key.
func (t *Transport) SealStoreReseal(ctx context.Context, req *transport.SealStoreResealRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.SealStoreReseal(localCaller(ctx), req)
}

// SealStoreStatus returns the platform store status.
func (t *Transport) SealStoreStatus(ctx context.Context) (*transport.SealStoreStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SealStoreStatus(localCaller(ctx))
}

// EscrowKey sends wrapped key material to every configured escrow agent.
func (t *Transport) EscrowKey(ctx context.Context, req *transport.EscrowRequest) ([]*transport.EscrowReceipt, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.EscrowKey(localCaller(ctx), req)
}

// RecoverKey retrieves wrapped key material from the first escrow agent that has it.
func (t *Transport) RecoverKey(ctx context.Context, req *transport.RecoverRequest) (*transport.RecoverResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.RecoverKey(localCaller(ctx), req)
}

// ListEscrowed returns the aggregated escrow records across every configured escrow agent.
func (t *Transport) ListEscrowed(ctx context.Context) ([]transport.EscrowRecord, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListEscrowed(localCaller(ctx))
}

// RevokeEscrow removes an escrowed key from every configured escrow agent.
func (t *Transport) RevokeEscrow(ctx context.Context, escrowID string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.RevokeEscrow(localCaller(ctx), escrowID)
}

// Key Version Operations

// ListKeyVersions lists a key's versions.
func (t *Transport) ListKeyVersions(ctx context.Context, req *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListKeyVersions(localCaller(ctx), req)
}

// EnableKeyVersion enables a version of a key.
func (t *Transport) EnableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.EnableKeyVersion(localCaller(ctx), req)
}

// DisableKeyVersion disables a version of a key.
func (t *Transport) DisableKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.DisableKeyVersion(localCaller(ctx), req)
}

// RetireKeyVersion retires a version of a key.
func (t *Transport) RetireKeyVersion(ctx context.Context, req *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.RetireKeyVersion(localCaller(ctx), req)
}

// EnableAllKeyVersions enables every disabled version of a key.
func (t *Transport) EnableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.EnableAllKeyVersions(localCaller(ctx), req)
}

// DisableAllKeyVersions disables every non-current version of a key.
func (t *Transport) DisableAllKeyVersions(ctx context.Context, req *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.DisableAllKeyVersions(localCaller(ctx), req)
}

// RotateScopeKeys rotates every key of a tenant.
func (t *Transport) RotateScopeKeys(ctx context.Context, req *transport.RotateScopeKeysRequest) (*transport.RotateScopeKeysResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.RotateScopeKeys(localCaller(ctx), req)
}

// TPM Policy Operations

// TPMPolicyCreate creates a named TPM policy.
func (t *Transport) TPMPolicyCreate(ctx context.Context, req *transport.TPMPolicyCreateRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyCreate(localCaller(ctx), req)
}

// TPMPolicyGet returns a named TPM policy.
func (t *Transport) TPMPolicyGet(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyGet(localCaller(ctx), req)
}

// TPMPolicyList returns a tenant's TPM policies.
func (t *Transport) TPMPolicyList(ctx context.Context, req *transport.TPMPolicyListRequest) (*transport.TPMPolicyListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyList(localCaller(ctx), req)
}

// TPMPolicyUpdate re-captures a TPM policy, or updates one branch from
// signed reference values, and re-approves it.
func (t *Transport) TPMPolicyUpdate(ctx context.Context, req *transport.TPMPolicyUpdateRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyUpdate(localCaller(ctx), req)
}

// TPMPolicyRevoke withdraws a TPM policy's approval.
func (t *Transport) TPMPolicyRevoke(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyRevoke(localCaller(ctx), req)
}

// TPMPolicyVerify compares a TPM policy's PCR values with the live ones.
func (t *Transport) TPMPolicyVerify(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicyVerifyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyVerify(localCaller(ctx), req)
}

// TPMPolicyDelete deletes a TPM policy no object is assigned to.
func (t *Transport) TPMPolicyDelete(ctx context.Context, req *transport.TPMPolicyDeleteRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.TPMPolicyDelete(localCaller(ctx), req)
}

// TPMPolicyObjects lists the objects assigned to a TPM policy.
func (t *Transport) TPMPolicyObjects(ctx context.Context, req *transport.TPMPolicyRequest) (*transport.TPMPolicyObjectsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyObjects(localCaller(ctx), req)
}

// TPMPolicySetAutoUnseal sets or clears a TPM policy's auto-unseal mark.
func (t *Transport) TPMPolicySetAutoUnseal(ctx context.Context, req *transport.TPMPolicyAutoUnsealRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicySetAutoUnseal(localCaller(ctx), req)
}

// TPMPolicySetDescription replaces a TPM policy's description.
func (t *Transport) TPMPolicySetDescription(ctx context.Context, req *transport.TPMPolicyDescriptionRequest) (*transport.TPMPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicySetDescription(localCaller(ctx), req)
}

// TPMObjectPolicy returns the TPM policy a key or sealed object was created under.
func (t *Transport) TPMObjectPolicy(ctx context.Context, req *transport.TPMObjectPolicyRequest) (*transport.TPMObjectPolicyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMObjectPolicy(localCaller(ctx), req)
}

// TPMPolicyRotateAuthority rotates a tenant's TPM policy authority.
func (t *Transport) TPMPolicyRotateAuthority(ctx context.Context, req *transport.TPMAuthorityRotateRequest) (*transport.TPMAuthorityRotateResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TPMPolicyRotateAuthority(localCaller(ctx), req)
}

// GetTenantTPMMode returns a tenant's TPM mode.
func (t *Transport) GetTenantTPMMode(ctx context.Context, tenantID string) (*transport.TenantTPMModeResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetTenantTPMMode(localCaller(ctx), tenantID)
}

// SetTenantTPMMode changes a tenant's TPM mode.
func (t *Transport) SetTenantTPMMode(ctx context.Context, req *transport.SetTenantTPMModeRequest) (*transport.TenantTPMModeResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SetTenantTPMMode(localCaller(ctx), req)
}

// TenantVTPMStatus reports a tenant's virtual TPM.
func (t *Transport) TenantVTPMStatus(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TenantVTPMStatus(localCaller(ctx), tenantID)
}

// TenantVTPMStart starts a tenant's virtual TPM.
func (t *Transport) TenantVTPMStart(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TenantVTPMStart(localCaller(ctx), tenantID)
}

// TenantVTPMStop stops a tenant's virtual TPM.
func (t *Transport) TenantVTPMStop(ctx context.Context, tenantID string) (*transport.TenantVTPMStatusResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TenantVTPMStop(localCaller(ctx), tenantID)
}

// TrustRootList lists the platform trust roots, optionally of one purpose.
func (t *Transport) TrustRootList(ctx context.Context, req *transport.TrustRootListRequest) (*transport.TrustRootListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TrustRootList(localCaller(ctx), req)
}

// TrustRootGet returns one platform trust root, its PEM included.
func (t *Transport) TrustRootGet(ctx context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TrustRootGet(localCaller(ctx), req)
}

// TrustRootImport adds the certificates of a PEM bundle to the trust roots.
func (t *Transport) TrustRootImport(ctx context.Context, req *transport.TrustRootImportRequest) (*transport.TrustRootImportResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TrustRootImport(localCaller(ctx), req)
}

// TrustRootQuarantine reclassifies a platform trust root as synced.
func (t *Transport) TrustRootQuarantine(ctx context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.TrustRootQuarantine(localCaller(ctx), req)
}

// TrustRootRemove deletes a platform trust root.
func (t *Transport) TrustRootRemove(ctx context.Context, req *transport.TrustRootRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.TrustRootRemove(localCaller(ctx), req)
}

// OIDC Credential Operations

// OIDCCredentialCreate creates a server-side OIDC credential.
func (t *Transport) OIDCCredentialCreate(ctx context.Context, req *transport.OIDCCredentialCreateRequest) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialCreate(localCaller(ctx), req)
}

// OIDCCredentialImport imports tokens into an OIDC credential.
func (t *Transport) OIDCCredentialImport(ctx context.Context, req *transport.OIDCCredentialImportRequest) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialImport(localCaller(ctx), req)
}

// OIDCCredentialGet returns an OIDC credential's public view.
func (t *Transport) OIDCCredentialGet(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialGet(localCaller(ctx), req)
}

// OIDCCredentialList returns the OIDC credentials of a tenant the caller can see.
func (t *Transport) OIDCCredentialList(ctx context.Context, req *transport.OIDCCredentialListRequest) (*transport.OIDCCredentialListResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialList(localCaller(ctx), req)
}

// OIDCCredentialDelete deletes an OIDC credential.
func (t *Transport) OIDCCredentialDelete(ctx context.Context, req *transport.OIDCCredentialRef) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.OIDCCredentialDelete(localCaller(ctx), req)
}

// OIDCCredentialRefresh refreshes an OIDC credential now.
func (t *Transport) OIDCCredentialRefresh(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialRefresh(localCaller(ctx), req)
}

// OIDCCredentialGetAccessToken returns a current access token of an OIDC credential.
func (t *Transport) OIDCCredentialGetAccessToken(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCAccessToken, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialGetAccessToken(localCaller(ctx), req)
}

// OIDCCredentialDeviceStart starts a device login for an OIDC credential.
func (t *Transport) OIDCCredentialDeviceStart(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialDeviceStart(localCaller(ctx), req)
}

// OIDCCredentialDevicePoll polls an OIDC credential's device login once.
func (t *Transport) OIDCCredentialDevicePoll(ctx context.Context, req *transport.OIDCCredentialRef) (*transport.OIDCCredential, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.OIDCCredentialDevicePoll(localCaller(ctx), req)
}

// CreateTenant creates a new tenant.
func (t *Transport) CreateTenant(ctx context.Context, req *transport.CreateTenantRequest) (*transport.CreateTenantResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.CreateTenant(localCaller(ctx), req)
}

// GetTenant retrieves a tenant by ID.
func (t *Transport) GetTenant(ctx context.Context, tenantID string) (*transport.GetTenantResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetTenant(localCaller(ctx), tenantID)
}

// ListTenants lists all tenants.
func (t *Transport) ListTenants(ctx context.Context) (*transport.ListTenantsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListTenants(localCaller(ctx))
}

// DeleteTenant deletes a tenant.
func (t *Transport) DeleteTenant(ctx context.Context, tenantID string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.DeleteTenant(localCaller(ctx), tenantID)
}

// PairDevice pairs req's device into the caller's tenant device registry
// through the in-process service, gated on device:pair.
func (t *Transport) PairDevice(ctx context.Context, req *transport.PairDeviceRequest) (*transport.PairDeviceResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.PairDevice(ctx, req)
}

// RevokeDevice revokes the caller's tenant's device deviceID through the
// in-process service, gated on device:revoke.
func (t *Transport) RevokeDevice(ctx context.Context, deviceID string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.RevokeDevice(ctx, deviceID)
}

// ShareDevice grants subject use of the caller's tenant's device deviceID
// through the in-process service, gated on device:share.
func (t *Transport) ShareDevice(ctx context.Context, deviceID, subject string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.ShareDevice(ctx, deviceID, subject)
}

// UnshareDevice withdraws subject's use of the caller's tenant's device
// deviceID through the in-process service, gated on device:share.
func (t *Transport) UnshareDevice(ctx context.Context, deviceID, subject string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.UnshareDevice(ctx, deviceID, subject)
}

// SyncDevices returns the caller's tenant's device records with their shares
// through the in-process service, gated on device:sync.
func (t *Transport) SyncDevices(ctx context.Context) (*transport.SyncDevicesResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SyncDevices(ctx)
}

// UpdateTenantEntitlements updates a tenant's feature entitlements.
func (t *Transport) UpdateTenantEntitlements(ctx context.Context, req *transport.UpdateTenantEntitlementsRequest) (*transport.UpdateTenantEntitlementsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.UpdateTenantEntitlements(localCaller(ctx), req)
}

// UpdateTenantQuotas updates a tenant's resource quotas.
func (t *Transport) UpdateTenantQuotas(ctx context.Context, req *transport.UpdateTenantQuotasRequest) (*transport.UpdateTenantQuotasResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.UpdateTenantQuotas(localCaller(ctx), req)
}

// SubmitCredential submits a credential for manual mode.
func (t *Transport) SubmitCredential(ctx context.Context, req *transport.CredentialSubmitRequest) (*transport.CredentialSubmitResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SubmitCredential(localCaller(ctx), req)
}

// GetCredentialStrategy returns the configured credential strategy.
func (t *Transport) GetCredentialStrategy(ctx context.Context) (*transport.CredentialStrategyResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetCredentialStrategy(localCaller(ctx))
}

// ==================== User Operations ====================
//
// The embedded transport delegates user management directly to the in-process
// xkms service, which backs it with the embedded qrdb node.

// CreateUser creates a new xkms user.
func (t *Transport) CreateUser(ctx context.Context, req *transport.CreateUserRequest) (*transport.GetUserResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.CreateUser(localCaller(ctx), req)
}

// ListUsers lists xkms users.
func (t *Transport) ListUsers(ctx context.Context, opts ...transport.ListOption) (*transport.ListUsersResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListUsers(localCaller(ctx), opts...)
}

// GetUser retrieves a single xkms user by username.
func (t *Transport) GetUser(ctx context.Context, username string) (*transport.GetUserResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetUser(localCaller(ctx), username)
}

// DeleteUser removes an xkms user by username.
func (t *Transport) DeleteUser(ctx context.Context, username string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.DeleteUser(localCaller(ctx), username)
}

// EnableUser enables an xkms user by username.
func (t *Transport) EnableUser(ctx context.Context, username string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.EnableUser(localCaller(ctx), username)
}

// DisableUser disables an xkms user by username.
func (t *Transport) DisableUser(ctx context.Context, username string) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.DisableUser(localCaller(ctx), username)
}

// BindUserCert binds an mTLS certificate SPKI thumbprint to an xkms user.
func (t *Transport) BindUserCert(ctx context.Context, username, thumbprint string, notAfterUnix int64) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.BindUserCert(localCaller(ctx), username, thumbprint, notAfterUnix)
}

// ListUserCredentials lists the credentials registered to an xkms user.
func (t *Transport) ListUserCredentials(ctx context.Context, username string) (*transport.ListUserCredentialsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListUserCredentials(localCaller(ctx), username)
}

// Compile-time check that the embedded transport serves the whole client
// surface.
var _ transport.Client = (*Transport)(nil)
