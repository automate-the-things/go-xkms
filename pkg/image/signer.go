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

package image

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/encoding"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// SignerConfig configures an image Signer.
type SignerConfig struct {
	// Signer is the KMS key that signs: a TPM, PKCS#11 or cloud KMS
	// crypto.Signer. pkg/image never loads a key file: NewSigner accepts
	// only a KMSSigner whose backend names a KMS key store, and refuses
	// any other signer, a software private key included, with
	// ErrSoftwareKey.
	Signer crypto.Signer

	// Certificate is Signer's code-signing certificate, issued under
	// TrustedCA's code-signing profile (see RequestCodeSigningCertificate).
	Certificate *x509.Certificate

	// Chain is Certificate's issuer chain up to, and including, the root.
	Chain []*x509.Certificate

	// Registry pushes the attestations.
	Registry RegistryClient

	// Timestamper, when set, adds an RFC 3161 timestamp over every
	// envelope.
	Timestamper Timestamper

	// Log receives an image-signed entry for every pushed signature
	// (docs/SPEC.md, transparency-log) before the push. It is required:
	// NewSigner refuses a nil Log with ErrLogRequired, and SignImage fails
	// when the CA key cannot sign the log's heads (tlog.Required), so no
	// signature is ever published without its log entry.
	Log tlog.Appender

	// TransparencyLog, when set, also receives every signed attestation in
	// full, after Log has its entry and before the push; nil means no such
	// append. It is optional and does not replace Log, which receives the
	// image-signed entry either way.
	TransparencyLog TransparencyLog

	// OperatorPolicy and TenantPolicy, when set, are the crypto policies
	// the envelope signature must be allowed by under their
	// signed-document use (docs/crypto-agility/engineering.md section 4).
	// SignImage refuses a key whose signature is outside either before the
	// key is used, and NewSigner refuses an invalid policy. Nil limits
	// nothing.
	OperatorPolicy, TenantPolicy *cryptoagility.Policy
}

// TransparencyLog receives whole signed image attestations, for a caller
// that keeps them in a log of its own; pkg/image ships no implementation.
// SPEC row image-signing's "every signature appended to the transparency
// log" is met by SignerConfig.Log, a tlog.Appender such as
// tlog.NodeAppender, which every Signer requires.
type TransparencyLog interface {
	// Append records attestation, signed over the image whose manifest
	// digest is digest. An error stops SignImage before the push.
	Append(ctx context.Context, digest string, attestation *Attestation) error
}

// Signer signs container images: it attests an image digest in a DSSE
// envelope over an in-toto statement and pushes it to the image's
// registry.
type Signer struct {
	signer         crypto.Signer
	certificate    *x509.Certificate
	certificatePEM []byte
	chainPEM       []byte
	registry       RegistryClient
	timestamper    Timestamper
	nodeLog        tlog.Appender
	signerID       string
	log            TransparencyLog
	policies       []*cryptoagility.Policy
	// repository, when set, is the only repository whose images this
	// signer signs and pushes attestations for (NewRepositorySigner).
	repository string
}

// SignOptions shapes the statement an image is attested with.
type SignOptions struct {
	// PredicateType is the statement's predicate type; PredicateTypeCosign
	// when empty.
	PredicateType string

	// Predicate is the statement's predicate, a JSON value. It may be empty
	// only for PredicateTypeCosign, which then wraps no data, timestamped
	// at signing.
	Predicate json.RawMessage
}

// SignResult describes a signed image.
type SignResult struct {
	// Digest is the signed manifest digest.
	Digest string

	// Envelope is the pushed DSSE envelope JSON.
	Envelope []byte

	// Timestamp is the DER RFC 3161 TimeStampResp over Envelope; empty
	// without a Timestamper.
	Timestamp []byte

	// Push describes where the registry stored the attestation.
	Push *PushResult
}

// CertificateIssuer issues certificates from CSRs; TrustedCA's issuer
// (ca.CAIssuer) satisfies it.
type CertificateIssuer interface {
	SignCSR(ctx context.Context, csrPEM []byte, opts *ca.SignOptions) (*x509.Certificate, error)
}

// NewSigner returns a Signer for cfg. The certificate must certify the
// signer's key for code signing and be valid now, cfg.Log must be set, and a
// crypto policy cfg names must be valid.
func NewSigner(cfg *SignerConfig) (*Signer, error) {
	if cfg == nil || cfg.Signer == nil {
		return nil, ErrSignerRequired
	}
	signer, err := checkKMSSigner(cfg.Signer)
	if err != nil {
		return nil, err
	}
	if cfg.Certificate == nil {
		return nil, ErrCertificateRequired
	}
	if cfg.Registry == nil {
		return nil, ErrRegistryRequired
	}
	if cfg.Log == nil {
		return nil, ErrLogRequired
	}
	policies := []*cryptoagility.Policy{cfg.OperatorPolicy, cfg.TenantPolicy}
	if err := validatePolicies(policies...); err != nil {
		return nil, err
	}
	if err := checkCodeSigning(cfg.Certificate, signer.Public(), time.Now()); err != nil {
		return nil, err
	}

	certificatePEM, err := encoding.EncodeCertificatePEM(cfg.Certificate)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrEncodingFailed, Cause: err}
	}
	var chainPEM []byte
	if len(cfg.Chain) > 0 {
		chainPEM, err = encoding.EncodeCertificateChainPEM(cfg.Chain)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrEncodingFailed, Cause: err}
		}
	}
	signerSum := sha256.Sum256(cfg.Certificate.Raw)
	return &Signer{
		signer:         signer,
		certificate:    cfg.Certificate,
		certificatePEM: certificatePEM,
		chainPEM:       chainPEM,
		registry:       cfg.Registry,
		timestamper:    cfg.Timestamper,
		nodeLog:        tlog.Required(cfg.Log),
		signerID:       hex.EncodeToString(signerSum[:]),
		log:            cfg.TransparencyLog,
		policies:       policies,
	}, nil
}

// SignImage resolves ref to its manifest digest, signs an in-toto
// statement with that digest as subject into a DSSE envelope, timestamps
// the envelope when the Signer has a Timestamper, and pushes it as an OCI
// 1.1 referrer and to the image's cosign ".att" tag. A signature outside the
// Signer's crypto policies is refused with cryptoagility.ErrNoAllowedAlgorithm
// before the key is used, and so is an image whose digest no ".att" tag can
// be made from, with ErrInvalidDigest. opts may be nil.
func (s *Signer) SignImage(ctx context.Context, ref string, opts *SignOptions) (*SignResult, error) {
	reference, err := ParseReference(ref)
	if err != nil {
		return nil, err
	}
	if s.repository != "" && reference.Repository != s.repository {
		return nil, fmt.Errorf("%w: %q is not %q", ErrRepositoryMismatch, reference.Repository, s.repository)
	}
	predicateType, predicate, err := opts.predicate(time.Now())
	if err != nil {
		return nil, err
	}
	if err := checkValidity(s.certificate, time.Now()); err != nil {
		return nil, err
	}
	_, hash, err := signatureInput(s.signer.Public(), nil)
	if err != nil {
		return nil, err
	}
	if err := permitSignature(signatureName(s.signer.Public(), hash), s.signer.Public(), time.Time{}, s.policies...); err != nil {
		return nil, err
	}

	subject, err := s.registry.Resolve(ctx, reference)
	if err != nil {
		return nil, err
	}
	pinned, err := reference.WithDigest(subject.Digest)
	if err != nil {
		return nil, err
	}
	// An image no attestation tag can be made for cannot be pushed to: it is
	// refused before the key signs and the log records the signature.
	if _, err := pinned.AttestationTag(); err != nil {
		return nil, err
	}
	statement, err := newStatement(reference.Name(), subject.Digest, predicateType, predicate)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(statement)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrEncodingFailed, Detail: "statement", Cause: err}
	}
	env, err := signEnvelope(s.signer, PayloadTypeInToto, payload)
	if err != nil {
		return nil, err
	}
	envelope, err := json.Marshal(env)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrEncodingFailed, Detail: "envelope", Cause: err}
	}

	var timestamp []byte
	if s.timestamper != nil {
		timestamp, err = s.timestamper.Timestamp(ctx, envelope)
		if err != nil {
			return nil, err
		}
	}
	attestation := &Attestation{
		Envelope:      envelope,
		PredicateType: predicateType,
		Certificate:   s.certificatePEM,
		Chain:         s.chainPEM,
		Timestamp:     timestamp,
	}
	// The completed signature is appended to the image-signing transparency
	// log before it is published; a failed append fails the call with a
	// *tlog.AppendError and leaves nothing in the registry, so no published
	// signature is ever missing its log entry.
	envelopeSum := sha256.Sum256(envelope)
	if err := tlog.AppendEntry(ctx, s.nodeLog, tlog.ImageSigned{
		ImageDigest:    subject.Digest,
		EnvelopeSHA256: hex.EncodeToString(envelopeSum[:]),
		Signer:         s.signerID,
	}); err != nil {
		return nil, err
	}
	if s.log != nil {
		if err := s.log.Append(ctx, subject.Digest, attestation); err != nil {
			return nil, &errs.Joined{Lead: ErrTransparencyLogFailed, Cause: err}
		}
	}
	push, err := s.registry.PushAttestation(ctx, pinned, subject, attestation)
	if err != nil {
		return nil, err
	}
	return &SignResult{Digest: subject.Digest, Envelope: envelope, Timestamp: timestamp, Push: push}, nil
}

// predicate returns the statement's predicate type and predicate.
func (o *SignOptions) predicate(now time.Time) (string, json.RawMessage, error) {
	if o == nil {
		o = &SignOptions{}
	}
	predicateType := valueOr(o.PredicateType, PredicateTypeCosign)
	if len(o.Predicate) > 0 {
		return predicateType, o.Predicate, nil
	}
	if predicateType != PredicateTypeCosign {
		return "", nil, &errs.Detail{Err: ErrInvalidStatement, Detail: "no predicate for type " + predicateType}
	}
	predicate, err := json.Marshal(cosignPredicate{Timestamp: now.UTC().Format(time.RFC3339)})
	if err != nil {
		return "", nil, &errs.Joined{Lead: ErrEncodingFailed, Detail: "predicate", Cause: err}
	}
	return predicateType, predicate, nil
}

// RequestCodeSigningCertificate has issuer certify signer's key under
// TrustedCA's code-signing profile for commonName, in tenant tenantID, which
// the CA stamps as the certificate's first organizational unit. The key
// stays in its KMS: only the CSR it signs leaves it.
func RequestCodeSigningCertificate(ctx context.Context, issuer CertificateIssuer, signer crypto.Signer, tenantID, commonName string) (*x509.Certificate, error) {
	if issuer == nil {
		return nil, ErrIssuerRequired
	}
	if signer == nil {
		return nil, ErrSignerRequired
	}
	signer, err := checkKMSSigner(signer)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(tenantID) == "" {
		return nil, ca.ErrTenantRequired
	}
	if strings.TrimSpace(commonName) == "" {
		return nil, ErrCommonNameRequired
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, signer)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrCSRFailed, Cause: err}
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: encoding.PEMTypeCertificateRequest, Bytes: der})

	certificate, err := issuer.SignCSR(ctx, csrPEM, &ca.SignOptions{TenantID: tenantID, Profile: ca.ProfileNameCodeSigning})
	if err != nil {
		return nil, &errs.Joined{Lead: ErrCertificateRequestFailed, Cause: err}
	}
	if err := checkCodeSigning(certificate, signer.Public(), time.Now()); err != nil {
		return nil, err
	}
	return certificate, nil
}

// KMSSigner is a crypto.Signer whose backend vouches for the key store
// holding its private key. The proof is a kmsprovenance.Key, which only
// go-xkms's own backends mint: the signers of the TPM, PKCS#11, AWS KMS, GCP
// KMS and Azure Key Vault backends, XKMSService.RepositorySigner's signers
// and sdk/go's XKMSSigner. XKMSSigner names a KMS store only when its client
// is one of the SDK's own transports to an xkms server, which refuses a Sign
// whose store changed; over any caller-written client its Key names no
// store. A Key binds the store type to the backend's
// own signer, and pkg/image signs through that signer, never through the
// value it was handed: a caller cannot label an in-memory private key as a
// KMS key, and a wrapper that embeds a backend signer still signs with the
// backend. pkg/image signs only with a KMSSigner whose store is a KMS
// (IsKMSStore); any other signer is refused like a software key.
type KMSSigner interface {
	crypto.Signer
	// KMSKey returns the backend's proof of the store that holds the key,
	// and the backend's signer.
	KMSKey() kmsprovenance.Key
}

// IsKMSStore reports whether store keeps its private keys out of the
// process, behind a TPM, a PKCS#11 token or a cloud KMS: the stores SPEC row
// image-signing allows. The software store, whose keys sign in process
// memory, and every other store are not KMS stores.
func IsKMSStore(store types.StoreType) bool {
	switch store {
	case types.StoreTPM2, types.StorePKCS11, types.StoreAWSKMS, types.StoreGCPKMS, types.StoreAzureKV:
		return true
	}
	return false
}

// checkKMSSigner refuses a signer whose key is not held by a KMS: one that
// is not a KMSSigner (an in-memory private key, or a wrapper of one) or
// whose backend reports a store IsKMSStore refuses, the software backend's
// included. It returns the backend's own signer, which is the one pkg/image
// signs with: provenance and the signing operation come from the same
// backend, never from the caller's value.
func checkKMSSigner(signer crypto.Signer) (crypto.Signer, error) {
	kms, ok := signer.(KMSSigner)
	if !ok {
		return nil, &errs.Detail{Err: ErrSoftwareKey, Detail: fmt.Sprintf("%T has no backend provenance", signer)}
	}
	key := kms.KMSKey()
	if store := key.Store(); !IsKMSStore(store) {
		return nil, &errs.Detail{Err: ErrSoftwareKey, Detail: fmt.Sprintf("key store %q is not a KMS", store)}
	}
	if key.Signer() == nil {
		return nil, &errs.Detail{Err: ErrSoftwareKey, Detail: "the backend names no signer"}
	}
	return key.Signer(), nil
}

// checkCodeSigning returns nil when certificate certifies publicKey, a
// supported key, for code signing and is valid at now.
func checkCodeSigning(certificate *x509.Certificate, publicKey crypto.PublicKey, now time.Time) error {
	if _, _, err := signatureInput(publicKey, nil); err != nil {
		return err
	}
	key, ok := publicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(certificate.PublicKey) {
		return ErrKeyMismatch
	}
	if err := checkCodeSigningUsage(certificate); err != nil {
		return err
	}
	return checkValidity(certificate, now)
}

// checkCodeSigningUsage returns nil when certificate carries the codeSigning
// extended key usage and the digitalSignature key usage. The signer checks
// it before signing and the verifier before trusting a signature.
func checkCodeSigningUsage(certificate *x509.Certificate) error {
	if !slices.Contains(certificate.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return &errs.Detail{Err: ErrNotCodeSigning, Detail: "no codeSigning extended key usage"}
	}
	if certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return &errs.Detail{Err: ErrNotCodeSigning, Detail: "no digitalSignature key usage"}
	}
	return nil
}

// checkValidity returns nil when now is within certificate's validity.
func checkValidity(certificate *x509.Certificate, now time.Time) error {
	if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
		return &errs.Detail{
			Err:    ErrCertificateNotValid,
			Detail: "valid " + certificate.NotBefore.UTC().Format(time.RFC3339) + " to " + certificate.NotAfter.UTC().Format(time.RFC3339),
		}
	}
	return nil
}
