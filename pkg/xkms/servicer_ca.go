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

package xkms

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"strings"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// CA attestation errors.
var (
	// ErrAttestationRequired is returned when the server requires attestation
	// but the client did not provide it.
	ErrAttestationRequired = errors.New("ca: attestation required for CSR signing")

	// ErrAttestationVerificationFailed is returned when the attestation proof
	// fails verification.
	ErrAttestationVerificationFailed = errors.New("ca: attestation verification failed")

	// ErrAttestationNotConfigured is returned when a CSR carries an attestation
	// but the server has no attestation trust anchors wired at all. The request
	// is refused rather than admitted: without an anchor the caller-supplied
	// chain proves nothing, so accepting it would silently downgrade the
	// hardware-attestation gate to a no-op.
	ErrAttestationNotConfigured = errors.New("ca: attestation trust anchors not configured")

	// ErrAttestationFormatNotConfigured is returned when a CSR requests an
	// attestation format for which no trust anchors are configured. It prevents
	// a caller from selecting an unanchored format to bypass the gate.
	ErrAttestationFormatNotConfigured = errors.New("ca: no attestation trust anchors configured for format")

	// ErrAttestationVerifierInvalid is returned when a verifier offered to
	// SetAttestationVerifiers cannot enforce anchoring.
	ErrAttestationVerifierInvalid = errors.New("ca: invalid attestation verifier")
)

// getCA returns the typed CA provider. Returns ErrNotConfigured if no CA is wired.
func (s *XKMSService) getCA() (provider.CA, error) {
	ca := s.ca.load()
	if ca == nil {
		return nil, ErrNotConfigured
	}
	return ca, nil
}

// GetCABundle retrieves the CA certificate bundle.
func (s *XKMSService) GetCABundle(ctx context.Context, req *transport.GetCABundleRequest) (resp *transport.GetCABundleResponse, err error) {
	if err := requireIdentity(ctx, "get ca bundle"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpGet, caMetricsBackend, start, err) }()

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}

	bundlePEM, err := ca.CABundle()
	if err != nil {
		return nil, &ErrCAOperation{Operation: "get bundle", Err: err}
	}

	// Parse individual DER certificates from PEM bundle.
	var certs [][]byte
	rest := bundlePEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certs = append(certs, block.Bytes)
		}
	}

	return &transport.GetCABundleResponse{
		BundlePEM:    bundlePEM,
		Certificates: certs,
		ContentType:  "application/x-pem-file",
	}, nil
}

// GetCACertificate retrieves the CA certificate.
func (s *XKMSService) GetCACertificate(ctx context.Context, req *transport.GetCACertificateRequest) (resp *transport.GetCACertificateResponse, err error) {
	if err := requireIdentity(ctx, "get ca certificate"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpGet, caMetricsBackend, start, err) }()

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}

	cert, err := ca.CACertificate()
	if err != nil {
		return nil, &ErrCAOperation{Operation: "get certificate", Err: err}
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	return &transport.GetCACertificateResponse{
		CertificatePEM: certPEM,
		Subject:        cert.Subject.String(),
		Issuer:         cert.Issuer.String(),
		SerialNumber:   cert.SerialNumber.Text(16),
		NotBefore:      cert.NotBefore.UTC().Format("2006-01-02T15:04:05Z"),
		NotAfter:       cert.NotAfter.UTC().Format("2006-01-02T15:04:05Z"),
		IsCA:           cert.IsCA,
	}, nil
}

// SignCSR signs a certificate signing request using the CA.
//
// Authorization is not decided here. Every transport that reaches this method
// has already required the operation's declared permission, certs:issue,
// from the qrdb authorizer before dispatching -- REST and its HTTP/3 (QUIC)
// listener through pkg/api/rest/routes.go, MCP through pkg/api/mcp/authz.go --
// exactly as for every other servicer method; gRPC signs through the CA under
// the same certs:issue check (pkg/api/grpc/service_ca.go). A second, local decision here once
// compared the identity's roles against role NAMES while identities carry
// role IDENTIFIERS, and so refused every authenticated caller (go-xkms#1074).
// The one decision made here is below that gate: a request for the svc SPIFFE
// kind also needs certs:issue_service (checkSPIFFEKind, go-xkms#1659).
func (s *XKMSService) SignCSR(ctx context.Context, req *transport.SignCSRRequest) (resp *transport.SignCSRResponse, err error) {
	if err := requireIdentity(ctx, "sign csr"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpSign, caMetricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if len(req.CSRPEM) == 0 {
		return nil, ErrNilData
	}

	// Verify attestation if provided. When the server requires attestation
	// (future config flag), missing attestation will be rejected.
	if req.AttestationFormat != "" {
		if err := s.verifyCSRAttestation(req); err != nil {
			return nil, err
		}
	}

	// The tenant stamped into the SPIFFE SAN is caller-supplied and login
	// derives the caller's tenant from it, so a tenant-scoped caller may name
	// only its own tenant (or none). Naming another tenant would mint a
	// credential for that tenant and is refused with a *TenantBindingError
	// that reads as not-found.
	if req.TenantID != "" {
		if _, err := ownTenant(ctx, "sign csr", req.TenantID); err != nil {
			return nil, err
		}
	}
	if err := s.checkSPIFFEKind(ctx, req); err != nil {
		return nil, err
	}

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}
	if err := s.refuseOtherIssuer(ctx, ca, "sign csr", req.Profile); err != nil {
		return nil, err
	}

	// Every issued certificate carries the caller's tenant (which a named
	// tenant was bound to above) as the subject's first organizational unit.
	// A login certificate is also stamped, under a configured trust domain,
	// with the same tenant's SPIFFE SAN: go-qrdb's TenantFromClientCert names
	// a tenant only when the two agree, so a login certificate without the
	// SAN cannot log in, and its tenant comes from the authenticated caller,
	// never only from an explicit request tenant. Other profiles carry no user
	// identity and get the SAN only when the request names a tenant: code
	// signing forbids URI SANs, and a server name (an empty or wildcard CN) is
	// no SPIFFE path segment. The SPIFFE kind defaults to "user" and the name
	// to the CSR subject CommonName (resolved inside the CA); a request kind
	// was checked above.
	trustDomain := ""
	if req.TenantID != "" || issuesLoginCertificate(req.Profile) {
		trustDomain = s.SPIFFETrustDomain()
	}
	tenant, err := callerTenant(ctx, "sign csr")
	if err != nil {
		return nil, err
	}
	cert, err := ca.SignCSRWithSPIFFE(ctx, req.CSRPEM, req.Profile, req.ValidityDays, trustDomain, tenant, req.SPIFFEKind, "")
	if err != nil {
		return nil, &ErrCAOperation{Operation: "sign csr", Err: err}
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	// The chain is the issuer's whole path to the root (#3413): a client
	// that installs the leaf and ChainPEM verifies against a root-only pool
	// however deep the offline hierarchy is.
	chainPEM, err := ca.CABundle()
	if err != nil {
		return nil, &ErrCAOperation{Operation: "get ca bundle", Err: err}
	}

	return &transport.SignCSRResponse{
		CertificatePEM: certPEM,
		ChainPEM:       chainPEM,
		SerialNumber:   cert.SerialNumber.Text(16),
	}, nil
}

// refuseOtherIssuer refuses to issue a certificate of the caller's tenant
// under profile (op names the verb: SignCSR and IssueCertificate both call
// it) unless ca, the one CA either verb signs with, is the tenant's issuer
// and, for a unit or node certificate, its signature is one the policies
// still allow. The issuer is the certificate tenantIssuer resolves, whose
// algorithm discovery reports (tenantIssuerKey): a tenant whose
// certificates another CA certificate issues, even one over the same key
// (another subject, name constraints or chain), or whose issuer cannot be
// resolved, gets no certificate from a CA discovery does not name. For a
// unit or node certificate (issuerPolicyProfile) the issuer's key is then
// rated under the operator policy and the tenant's for the
// certificate-issuer use, so a signature either retires is out of new use
// even when the issuer is the service-wide CA; other profiles are not
// that use's (docs/crypto-agility/engineering.md §3). A policy store that
// could not be opened refuses: only a deployment with no store at all has
// no policy. Without tenant records, and with no policy restricting that
// use, there is nothing to check: tenantIssuer is ca.
//
// A profile the CA never issues through either verb is refused before the
// issuer and the policies are looked at, with the CA's own refusal wrapped as
// the verb wraps a failed issuance, so neither hides why the request can
// never succeed.
func (s *XKMSService) refuseOtherIssuer(ctx context.Context, ca provider.CA, op, profile string) error {
	tenant, err := callerTenant(ctx, op)
	if err != nil {
		return err
	}
	if err := s.tenantRecordsAwaited(); err != nil {
		// The tenant issuers are not known yet: no certificate is signed
		// by a CA the records may refuse for the tenant.
		return fmt.Errorf("%w: %s: %w", ErrNotConfigured, op, err)
	}
	_, records := s.tenantRecords.load().(tenantIssuerCertificates)
	var operator, tenantPolicy *cryptoagility.Policy
	unit, err := issuerPolicyProfile(ca, profile)
	if err != nil {
		return &ErrCAOperation{Operation: op, Err: err}
	}
	if unit {
		if operator, tenantPolicy, err = s.issuerPolicies(s.CryptoPolicies(ctx)); err != nil {
			return err
		}
	}
	restricted := restrictsIssuerSignature(operator) || restrictsIssuerSignature(tenantPolicy)
	if !records && !restricted {
		return nil
	}
	own, err := ca.CACertificate()
	if err != nil {
		return &ErrCAOperation{Operation: "get certificate", Err: err}
	}
	if own == nil {
		return &ErrCAOperation{Operation: "get certificate", Err: ErrCertNotFound}
	}
	issuer := own
	if records {
		issuer, err = s.tenantIssuer(ctx, tenant)
		if err != nil {
			return &ErrCAOperation{Operation: "resolve the tenant issuer", Err: err}
		}
		if issuer == nil {
			return &ErrCAOperation{Operation: "resolve the tenant issuer", Err: ErrCertNotFound}
		}
		if !issuer.Equal(own) {
			return fmt.Errorf("%w: %s: the certificates of tenant %q are issued by CA %q, not by this service's CA %q",
				ErrNotConfigured, op, tenant, issuer.Subject.CommonName, own.Subject.CommonName)
		}
	}
	if !restricted {
		return nil
	}
	return issuerSignatureAllowed(op, tenant, issuer, operator, tenantPolicy)
}

// issuerPolicies passes on the crypto policies a read returned, except
// that a service with no policy store wired, and no recorded store fault,
// has no policy that retires anything; any other failure is no empty
// policy and refuses.
func (s *XKMSService) issuerPolicies(operator, tenant *cryptoagility.Policy, err error) (*cryptoagility.Policy, *cryptoagility.Policy, error) {
	if err == nil {
		return operator, tenant, nil
	}
	if store, fault := s.cryptoPolicyState(); fault == nil && store == nil && errors.Is(err, ErrNotConfigured) {
		return nil, nil, nil
	}
	return nil, nil, &ErrCAOperation{Operation: "read the crypto policies", Err: err}
}

// issuerSignatureAllowed refuses issuer, the CA that signs tenant's
// certificate, when the operator and tenant policies allow no signature
// of UseCertificateIssuerSignature under its key.
func issuerSignatureAllowed(op, tenant string, issuer *x509.Certificate, operator, tenantPolicy *cryptoagility.Policy) error {
	key, err := cryptoagility.KeyFromPublic(issuer.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: %s: the key of issuer %q cannot be rated: %w", ErrNotConfigured, op, issuer.Subject.CommonName, err)
	}
	allowed, err := cryptoagility.Allowed(cryptoagility.UseCertificateIssuerSignature, issuerSignatures, operator, tenantPolicy, key)
	if err != nil {
		return &ErrCAOperation{Operation: "rate the issuer signature", Err: err}
	}
	if len(allowed) == 0 {
		return &ErrValidation{
			Sentinel: cryptoagility.ErrNoAllowedAlgorithm,
			Detail: fmt.Sprintf("%s: issuer %q of tenant %q (%s) signs with a signature use %s does not allow",
				op, issuer.Subject.CommonName, tenant, issuer.PublicKeyAlgorithm, cryptoagility.UseCertificateIssuerSignature),
		}
	}
	return nil
}

// PermitIssuerSignature applies to issuer, the CA about to sign a
// certificate of the named tenant outside the XKMS issuance verbs (ACME
// finalization, which resolves its own signer, and a tenant's inspection
// authority, which signs itself), the check SignCSR and IssueCertificate
// apply (refuseOtherIssuer): the operator policy and the tenant's policy
// must allow a UseCertificateIssuerSignature signature
// under the issuer's key. A store fault or failed read refuses; a service
// with no policy store wired retires nothing. A caller may name its own tenant;
// any other tenant, the system tenant ("") included, needs platform scope and
// is otherwise refused as not found. A context with no identity is refused
// with auth.ErrUnauthenticated.
func (s *XKMSService) PermitIssuerSignature(ctx context.Context, tenant string, issuer *x509.Certificate) error {
	const op = "sign an ACME certificate"
	if err := admitTenantRecord(ctx, op, tenant); err != nil {
		return err
	}
	name := scope.TenantName(tenant)
	var operator, tenantPolicy *cryptoagility.Policy
	store, err := s.cryptoPolicyStore()
	if err == nil {
		operator, tenantPolicy, err = cryptoPoliciesOf(ctx, store, name)
	}
	if operator, tenantPolicy, err = s.issuerPolicies(operator, tenantPolicy, err); err != nil {
		return err
	}
	if !restrictsIssuerSignature(operator) && !restrictsIssuerSignature(tenantPolicy) {
		return nil
	}
	if issuer == nil {
		return &ErrCAOperation{Operation: "rate the issuer signature", Err: ErrCertNotFound}
	}
	return issuerSignatureAllowed(op, name, issuer, operator, tenantPolicy)
}

// unitCertificateProfiles are the built-in CA profiles of unit and node
// certificates, the TLS certificates a unit or node presents in a
// handshake, whose issuer signature the certificate-issuer use governs
// (docs/crypto-agility/engineering.md §3): the server, client and
// tls-peer leaves, the ACME leaf and the x509-svid workload leaf
// (docs/SPEC.md: a unit identity). The empty profile selects the CA's
// default TLS leaf. A CA that resolves profiles (provider.ProfileUsageCA)
// is classified by the profile it resolves instead.
var unitCertificateProfiles = []string{"", "server", "client", "tls-peer", "acme-leaf", "x509-svid"}

// issuerPolicyProfile reports whether a certificate ca issues under profile
// is a unit or node certificate, the only one the certificate-issuer
// policy applies to. A CA that resolves its profiles
// (provider.ProfileUsageCA) is asked for the profile issuance really uses,
// so a TLS profile registered under another name is classified by what it
// issues: a certificate for TLS authentication (serverAuth, clientAuth or
// any usage) is a unit certificate, and a name the CA cannot resolve is
// treated as one, so the policy still applies. The error is non-nil only
// when the CA refuses the profile itself (the tcg-ek, tcg-ak, tcg-iak and
// publisher profiles, by name or registry alias): it is that refusal, which
// the CA marks with fs.ErrPermission because this package cannot import
// pkg/ca. Any other CA is classified by the built-in names
// (unitCertificateProfiles), matched case-insensitively, as the CA's profile
// registry matches them.
func issuerPolicyProfile(ca provider.CA, profile string) (bool, error) {
	if resolver, ok := ca.(provider.ProfileUsageCA); ok {
		usages, err := resolver.ProfileExtKeyUsage(profile)
		if errors.Is(err, fs.ErrPermission) {
			return false, err
		}
		if err != nil {
			return true, nil
		}
		for _, usage := range usages {
			switch usage {
			case x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageAny:
				return true, nil
			}
		}
		return false, nil
	}
	profile = strings.TrimSpace(profile)
	for _, unit := range unitCertificateProfiles {
		if strings.EqualFold(profile, unit) {
			return true, nil
		}
	}
	return false, nil
}

// loginProfiles are the CA profiles of TLS client (login) certificates: the
// client profile the xkey agent and device enrollment request, and the
// tls-peer profile of a peer that both serves and dials mutual TLS, which
// carries clientAuth and so logs in the same way.
var loginProfiles = []string{"client", "tls-peer"}

// issuesLoginCertificate reports whether a CSR signed under profile is a
// login certificate: a login profile, or no profile at all, which selects
// the CA's default TLS leaf with client authentication. Profile names match
// case-insensitively, as the CA's profile registry matches them.
func issuesLoginCertificate(profile string) bool {
	if profile == "" {
		return true
	}
	profile = strings.TrimSpace(profile)
	for _, login := range loginProfiles {
		if strings.EqualFold(profile, login) {
			return true
		}
	}
	return false
}

// SetAttestationVerifiers wires the per-format hardware-attestation verifiers
// used to verify attestation chains presented with a CSR. Keys are attestation
// format identifiers as they appear on the wire ("tpm2", "yubikey-piv"); they
// are normalized to lower case.
//
// Each verifier must carry at least one trust anchor. A verifier with no
// anchors cannot establish hardware provenance, so it is rejected here rather
// than stored — a misconfiguration must never downgrade the attestation gate to
// accepting a caller-minted chain. Formats with no configured verifier are
// refused at the gate; passing a nil or empty map leaves attestation-gated CSR
// signing failing closed.
func (s *XKMSService) SetAttestationVerifiers(verifiers map[string]*attestation.Verifier) error {
	normalized := make(map[string]*attestation.Verifier, len(verifiers))
	for format, verifier := range verifiers {
		key := normalizeAttestationFormat(format)
		if key == "" {
			return &errs.Detail{Err: ErrAttestationVerifierInvalid, Detail: "empty attestation format"}
		}
		if verifier == nil {
			return &errs.Detail{Err: ErrAttestationVerifierInvalid, Detail: "nil verifier for format " + key}
		}
		// A store-backed pool may be empty: VerifyChainAnchored refuses every attestation until a root is imported.
		if !verifier.StoreBacked() && verifier.TrustAnchorCount() == 0 {
			return &errs.Detail{Err: ErrAttestationVerifierInvalid, Detail: "no trust anchors for format " + key}
		}
		normalized[key] = verifier
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.attestationVerifiers = normalized
	return nil
}

// AttestationFormats returns the attestation formats that have trust anchors
// configured, in no particular order.
func (s *XKMSService) AttestationFormats() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	formats := make([]string, 0, len(s.attestationVerifiers))
	for format := range s.attestationVerifiers {
		formats = append(formats, format)
	}
	return formats
}

// attestationVerifierFor resolves the verifier registered for an attestation
// format. The boolean result is false when no verifier is configured for the
// format, in which case the caller must fail closed.
func (s *XKMSService) attestationVerifierFor(format string) (*attestation.Verifier, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	verifier, ok := s.attestationVerifiers[normalizeAttestationFormat(format)]
	return verifier, ok
}

// attestationVerifyOptions builds the options for an attestation chain walk.
// CurrentTime is left nil unless a clock has been injected, so a server always
// validates certificate lifetimes against time.Now().
func (s *XKMSService) attestationVerifyOptions() *attestation.VerifyOptions {
	s.mu.RLock()
	clock := s.attestationClock
	s.mu.RUnlock()

	opts := &attestation.VerifyOptions{}
	if clock != nil {
		at := clock().Unix()
		opts.CurrentTime = &at
	}
	return opts
}

// normalizeAttestationFormat canonicalizes a wire-supplied attestation format
// identifier so lookups are case- and whitespace-insensitive.
func normalizeAttestationFormat(format string) string {
	return strings.ToLower(strings.TrimSpace(format))
}

// verifyCSRAttestation verifies the attestation proof included in a CSR
// signing request. This proves the CSR's private key is stored in hardware.
//
// The attestation chain is caller-supplied and is therefore trusted only to the
// extent that it terminates at a trust anchor the operator configured for the
// requested format. The chain is ordered leaf-first and its shape is
// format-specific:
//
//	YubiKey PIV ("yubikey-piv"):
//	  certs[0] = slot attestation cert (signed by the f9 attestation cert)
//	  certs[1] = f9 attestation cert (signed by the Yubico PIV Root CA)
//	  anchor   = Yubico PIV Root CA
//
//	TPM 2.0 ("tpm2"):
//	  certs[0] = AK/IAK cert
//	  certs[1] = EK cert (signed by the TPM manufacturer CA)
//	  anchor   = TPM manufacturer root
//
// Anchors are registered per format, so a Yubico anchor can never validate a
// TPM chain and vice versa. Verification fails closed: a request whose format
// has no configured anchors is refused, never admitted.
func (s *XKMSService) verifyCSRAttestation(req *transport.SignCSRRequest) error {
	verifier, ok := s.attestationVerifierFor(req.AttestationFormat)
	if !ok {
		format := normalizeAttestationFormat(req.AttestationFormat)
		if len(s.AttestationFormats()) == 0 {
			slog.Warn("CSR attestation refused: no attestation trust anchors configured",
				"format", format)
			return &errs.Detail{Err: ErrAttestationNotConfigured, Detail: "format " + format}
		}
		slog.Warn("CSR attestation refused: unconfigured attestation format",
			"format", format)
		return &errs.Detail{Err: ErrAttestationFormatNotConfigured, Detail: format}
	}

	if len(req.AttestationChain) == 0 {
		return &errs.Detail{Err: ErrAttestationVerificationFailed, Detail: "empty attestation chain"}
	}

	// Parse the caller-supplied attestation certificate chain.
	certs := make([]*x509.Certificate, 0, len(req.AttestationChain))
	for i, der := range req.AttestationChain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return &errs.Detail{Err: ErrAttestationVerificationFailed, Detail: fmt.Sprintf("invalid certificate at index %d: %v", i, err)}
		}
		certs = append(certs, cert)
	}

	stmt := &attestation.AttestationStatement{
		Format:           normalizeAttestationFormat(req.AttestationFormat),
		CertificateChain: certs,
	}

	// VerifyChainAnchored performs structural validation (each certificate
	// signed by the next, none expired) and X.509 path validation terminating
	// at a configured anchor. It returns ErrNoTrustAnchors rather than passing
	// when the verifier holds no anchors. DICE evidence is verified by
	// dice.Verify there, against the request's nonce.
	opts := s.attestationVerifyOptions()
	opts.ExpectedNonce = req.AttestationNonce
	if err := verifier.VerifyChainAnchored(stmt, opts); err != nil {
		slog.Warn("attestation chain verification failed",
			"format", stmt.Format,
			"chain_length", len(certs),
			"leaf_subject", certs[0].Subject,
			"error", err)
		if errors.Is(err, dice.ErrNonceMismatch) || errors.Is(err, dice.ErrNonceRequired) {
			return &errs.Joined{Lead: ErrAttestationStale, Cause: err}
		}
		return &errs.Joined{Lead: ErrAttestationVerificationFailed, Cause: err}
	}

	// Chain verification does not establish that the hardware holds the key
	// being certified, nor, outside DICE, that the evidence was produced for
	// this request. Those are the invariants, applied through each format's
	// own mechanism.
	if err := s.enforceAttestationInvariants(stmt.Format, req, certs[0]); err != nil {
		return err
	}

	// Deployment policy on top of the invariants. Android evidence carries
	// claims no other format expresses -- verified boot state, bootloader
	// lock, the calling application -- so it has its own gate.
	if stmt.Format == AttestationFormatAndroidKey {
		if err := s.verifyAndroidCSRAttestation(req); err != nil {
			return err
		}
	}

	slog.Info("attestation verified",
		"format", stmt.Format,
		"chain_length", len(certs),
		"leaf_subject", certs[0].Subject)

	return nil
}

// IssueCertificate issues a new certificate from the CA.
//
// The tenant stamped onto the issued certificate's ownership record follows
// the same rule SignCSR documents: a tenant-scoped caller may name only its
// own tenant (or none, which is the system/platform scope), and naming
// another tenant is refused with a *TenantBindingError that reads as
// not-found. IssueCertificateRaw records the resolved tenant against the
// certificate's serial so a later revoke can be checked against it
// (go-xkms#1229).
func (s *XKMSService) IssueCertificate(ctx context.Context, req *transport.IssueCertificateRequest) (resp *transport.IssueCertificateResponse, err error) {
	if err := requireIdentity(ctx, "issue certificate"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpIssueCert, caMetricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if req.CommonName == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "common name required"}
	}

	if req.TenantID != "" {
		if _, err := ownTenant(ctx, "issue certificate", req.TenantID); err != nil {
			return nil, err
		}
	}

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}
	if err := s.refuseOtherIssuer(ctx, ca, "issue certificate", req.Profile); err != nil {
		return nil, err
	}

	tenant, err := callerTenant(ctx, "issue certificate")
	if err != nil {
		return nil, err
	}
	certPEM, chainPEM, keyPEM, serialHex, err := ca.IssueCertificateRaw(
		ctx,
		req.CommonName,
		req.Organization,
		req.SANs,
		req.ValidityDays,
		req.Profile,
		req.Algorithm,
		tenant,
	)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "issue certificate", Err: err}
	}

	return &transport.IssueCertificateResponse{
		CertificatePEM: certPEM,
		ChainPEM:       chainPEM,
		PrivateKeyPEM:  keyPEM,
		SerialNumber:   serialHex,
	}, nil
}

// RevokeCertificate revokes a certificate by serial number.
//
// Authorization is not decided here for the permission gate: every
// transport reaching this method has already required certs:revoke from
// the qrdb authorizer before dispatching, exactly like every other CA
// servicer method (see SignCSR's doc comment for the full list). What IS
// decided here is ownership: the certificate's issuing tenant, recorded at
// issuance by IssueCertificateRaw/SignCSRWithSPIFFE, is looked up and
// checked against the caller's own tenant with the same ownTenant binding
// (qrdbsdk.OwnTenant) every other tenant-scoped operation uses. Every caller may revoke only its
// own tenant's certificates; a system-tenant caller revokes the system
// tenant's own, never another tenant's. This closes go-xkms#1229: previously
// any authenticated caller holding certs:revoke could revoke any certificate
// regardless of which tenant it was issued for.
func (s *XKMSService) RevokeCertificate(ctx context.Context, req *transport.RevokeCertificateRequest) (resp *transport.RevokeCertificateResponse, err error) {
	if err := requireIdentity(ctx, "revoke certificate"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpRevokeCert, caMetricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if req.SerialNumber == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "serial number required"}
	}
	// A reason RFC 5280 §5.3.1 leaves unassigned is the caller's error on
	// every transport, MCP included, which calls this method directly: it is
	// refused here as a validation failure before anything is read.
	if !validRevocationReason(req.Reason) {
		return nil, &ErrValidation{Sentinel: errInvalidRevocationReason, Detail: fmt.Sprintf("unassigned revocation reason %d", req.Reason)}
	}

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}

	serial, err := parseSerialHex(req.SerialNumber)
	if err != nil {
		return nil, err
	}

	issuingTenant, err := ca.CertificateTenant(ctx, serial)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "revoke", Err: err}
	}
	// issuingTenant "" is the system tenant, never "the caller's own".
	if _, err := ownTenant(ctx, "revoke certificate", qrdbsdk.NormalizeTenantID(issuingTenant)); err != nil {
		return nil, err
	}

	if err := ca.Revoke(ctx, serial, req.Reason); err != nil {
		return nil, &ErrCAOperation{Operation: "revoke", Err: err}
	}

	return &transport.RevokeCertificateResponse{
		Success: true,
		Message: fmt.Sprintf("certificate %s revoked", req.SerialNumber),
	}, nil
}

// validRevocationReason reports whether reason is a CRLReason RFC 5280
// §5.3.1 assigns: 0-6 and 8-10. It mirrors ca.IsValidRevocationReason, which
// this package cannot import (pkg/ca imports pkg/xkms).
func validRevocationReason(reason int) bool {
	return reason >= 0 && reason <= 10 && reason != 7
}

// GenerateCRL generates a certificate revocation list.
func (s *XKMSService) GenerateCRL(ctx context.Context, req *transport.GenerateCRLRequest) (resp *transport.GenerateCRLResponse, err error) {
	if err := requireIdentity(ctx, "generate crl"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpGenerateCRL, caMetricsBackend, start, err) }()

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}

	crlDER, err := ca.GenerateCRL(ctx)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "generate crl", Err: err}
	}

	crlPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: crlDER,
	})

	return &transport.GenerateCRLResponse{
		CRLPEM: crlPEM,
	}, nil
}

// CRL returns the current CRL DER for the configured CA, regenerating and
// persisting it first only when none has been published yet or the
// published artifact's NextUpdate has passed. Unlike GenerateCRL, this does
// not force a new signing operation when a valid CRL is already published.
func (s *XKMSService) CRL(ctx context.Context) ([]byte, error) {
	if err := requireIdentity(ctx, "crl"); err != nil {
		return nil, err
	}
	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}

	crlDER, err := ca.CRL(ctx)
	if err != nil {
		return nil, &ErrCAOperation{Operation: "get crl", Err: err}
	}

	return crlDER, nil
}

// IsRevoked checks whether a certificate has been revoked, and since when. A
// revocation store that cannot answer is an error, never "not revoked".
func (s *XKMSService) IsRevoked(ctx context.Context, req *transport.IsRevokedRequest) (resp *transport.IsRevokedResponse, err error) {
	if err := requireIdentity(ctx, "is revoked"); err != nil {
		return nil, err
	}
	start := time.Now()
	defer func() { recordServiceOp(metrics.OpGet, caMetricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if req.SerialNumber == "" {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "serial number required"}
	}

	ca, err := s.getCA()
	if err != nil {
		return nil, err
	}

	serial, err := parseSerialHex(req.SerialNumber)
	if err != nil {
		return nil, err
	}

	revokedAt, revoked, err := ca.RevokedAt(ctx, &x509.Certificate{SerialNumber: serial})
	if err != nil {
		return nil, &ErrCAOperation{Operation: "is revoked", Err: err}
	}

	resp = &transport.IsRevokedResponse{
		Revoked: revoked,
	}
	if revoked {
		resp.RevokedAt = &revokedAt
		resp.Message = "certificate is revoked"
	} else {
		resp.Message = "certificate is not revoked"
	}

	return resp, nil
}

// parseSerialHex parses a hex serial number string, stripping optional 0x/0X prefix.
func parseSerialHex(s string) (*big.Int, error) {
	serialStr := strings.TrimPrefix(s, "0x")
	serialStr = strings.TrimPrefix(serialStr, "0X")
	serial := new(big.Int)
	if _, ok := serial.SetString(serialStr, 16); !ok {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "invalid serial number format"}
	}
	return serial, nil
}
