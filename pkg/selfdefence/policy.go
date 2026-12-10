package selfdefence

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// RootSource is the trust-root store as the verifier reads it: the
// certificates the store holds for one purpose. *truststore.DAOStore
// satisfies it. The verifier asks it on every verification, so a root the
// store withdraws stops verifying at once.
type RootSource interface {
	CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error)
}

// Signature is one signer's signature over an artefact's payload.
type Signature struct {
	// Chain is the signer's certificate first, then any intermediates up to
	// (not including) a trust root.
	Chain []*x509.Certificate
	// Algorithm is the signature algorithm, as x509.Certificate.CheckSignature
	// takes it.
	Algorithm x509.SignatureAlgorithm
	// Value is the signature.
	Value []byte
}

// Artefact is a tenant-signed payload: a response policy, an unlock
// statement or a custom script.
type Artefact struct {
	Payload    []byte
	Signatures []Signature
}

// Signer is a verified signer of an artefact.
type Signer struct {
	// Certificate is the signer's (leaf) certificate.
	Certificate *x509.Certificate
	// KeyID is the hex SHA-256 of the signer's SubjectPublicKeyInfo. Two
	// certificates for one key have one KeyID.
	KeyID string
}

// VerifierConfig configures a Verifier.
type VerifierConfig struct {
	// Roots is the trust-root store. Required.
	Roots RootSource
	// Purpose is the trust-root purpose under which tenant signer roots are
	// filed. Required.
	Purpose truststore.CertPurpose
	// Now returns the verification time; nil is time.Now.
	Now func() time.Time
}

// Verifier verifies tenant-signed artefacts against the trust-root store.
type Verifier struct {
	roots   RootSource
	purpose truststore.CertPurpose
	now     func() time.Time
}

// NewVerifier returns a Verifier for cfg.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.Roots == nil {
		return nil, ErrNoRoots
	}
	if cfg.Purpose == "" {
		return nil, ErrNoPurpose
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Verifier{roots: cfg.Roots, purpose: cfg.Purpose, now: now}, nil
}

// VerifyArtefact verifies every signature on a against the trust roots for
// tenant and returns the distinct signers, by key, in signature order. One
// signature that fails refuses the whole artefact.
func (v *Verifier) VerifyArtefact(tenant string, a Artefact) ([]Signer, error) {
	if tenant == "" {
		return nil, ErrNoTenant
	}
	if len(a.Signatures) == 0 {
		return nil, ErrUnsigned
	}
	roots, err := v.rootPool()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(a.Signatures))
	signers := make([]Signer, 0, len(a.Signatures))
	for i, sig := range a.Signatures {
		s, err := v.verifySignature(roots, tenant, a.Payload, sig)
		if err != nil {
			return nil, fmt.Errorf("signature %d: %w", i, err)
		}
		if !seen[s.KeyID] {
			seen[s.KeyID] = true
			signers = append(signers, s)
		}
	}
	return signers, nil
}

func (v *Verifier) rootPool() (*x509.CertPool, error) {
	certs, err := v.roots.CertificatesByPurpose(v.purpose)
	if err != nil {
		return nil, fmt.Errorf("selfdefence: read trust roots for %q: %w", v.purpose, err)
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

// verifySignature checks, in order, that the signer chains to a trust root,
// that its first OU is the tenant, and that the signature verifies.
func (v *Verifier) verifySignature(roots *x509.CertPool, tenant string, payload []byte, sig Signature) (Signer, error) {
	if len(sig.Chain) == 0 || sig.Chain[0] == nil {
		return Signer{}, fmt.Errorf("%w: no signer certificate", ErrUntrustedSigner)
	}
	leaf := sig.Chain[0]
	intermediates := x509.NewCertPool()
	for _, c := range sig.Chain[1:] {
		if c != nil {
			intermediates.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   v.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return Signer{}, fmt.Errorf("%w: %v", ErrUntrustedSigner, err)
	}
	if ous := leaf.Subject.OrganizationalUnit; len(ous) == 0 || ous[0] != tenant {
		ou := ""
		if len(ous) > 0 {
			ou = ous[0]
		}
		return Signer{}, &SignerError{Tenant: tenant, OU: ou, Subject: leaf.Subject.String()}
	}
	if sig.Algorithm == x509.UnknownSignatureAlgorithm {
		return Signer{}, fmt.Errorf("%w: no signature algorithm", ErrBadSignature)
	}
	if err := leaf.CheckSignature(sig.Algorithm, payload, sig.Value); err != nil {
		return Signer{}, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return Signer{Certificate: leaf, KeyID: hex.EncodeToString(sum[:])}, nil
}

// Response is a predetermined response to an incident on an HSM device.
type Response string

const (
	// ResponseLockdown refuses key operations and unseal until a tenant
	// quorum-signed unlock. It is the default.
	ResponseLockdown Response = "lockdown"
	// ResponseKeyWipe zeroizes the backend's tenant keys. It is refused
	// without a corroborating deterministic signal.
	ResponseKeyWipe Response = "key-wipe"
)

// Policy is a response policy: the response a tenant has chosen for its
// keys on the device.
type Policy struct {
	// Tenant is the tenant the policy belongs to.
	Tenant string `json:"tenant"`
	// Response is the response to apply; empty is ResponseLockdown.
	Response Response `json:"response,omitempty"`
}

// ParsePolicy parses a policy payload (JSON, unknown fields refused). A
// policy naming no response is a lockdown policy.
func ParsePolicy(payload []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrMalformedPolicy, err)
	}
	if dec.More() {
		return Policy{}, fmt.Errorf("%w: trailing data", ErrMalformedPolicy)
	}
	if p.Tenant == "" {
		return Policy{}, fmt.Errorf("%w: no tenant", ErrMalformedPolicy)
	}
	switch p.Response {
	case "":
		p.Response = ResponseLockdown
	case ResponseLockdown, ResponseKeyWipe:
	default:
		return Policy{}, fmt.Errorf("%w: %q", ErrUnknownResponse, p.Response)
	}
	return p, nil
}

// VerifiedPolicy is a response policy whose signatures verified for its
// tenant. Only Verifier.VerifyPolicy makes one.
type VerifiedPolicy struct {
	policy  Policy
	signers []Signer
}

// Tenant returns the policy's tenant.
func (p *VerifiedPolicy) Tenant() string { return p.policy.Tenant }

// Response returns the policy's response.
func (p *VerifiedPolicy) Response() Response { return p.policy.Response }

// Signers returns the policy's verified signers.
func (p *VerifiedPolicy) Signers() []Signer { return append([]Signer(nil), p.signers...) }

// VerifyPolicy verifies a as a response policy of tenant: every signature
// verifies (VerifyArtefact), the payload parses (ParsePolicy) and names
// tenant.
func (v *Verifier) VerifyPolicy(tenant string, a Artefact) (*VerifiedPolicy, error) {
	signers, err := v.VerifyArtefact(tenant, a)
	if err != nil {
		return nil, err
	}
	p, err := ParsePolicy(a.Payload)
	if err != nil {
		return nil, err
	}
	if p.Tenant != tenant {
		return nil, fmt.Errorf("%w: policy of %q verified for %q", ErrTenantMismatch, p.Tenant, tenant)
	}
	return &VerifiedPolicy{policy: p, signers: signers}, nil
}
