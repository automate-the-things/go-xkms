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

package staticpw

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/vaultkey"
)

// FactorRule is a tenant's rule on the factors that open a person's own
// vault.
type FactorRule string

// Factor rules.
const (
	// FactorRuleAny lets every enrolled factor open the vault.
	FactorRuleAny FactorRule = "any"
	// FactorRuleKeyWithPIN lets only a key open the vault that its maker
	// attests can be used only with its PIN.
	FactorRuleKeyWithPIN FactorRule = "key_with_pin"
)

// ErrVaultFactorNotAllowed is returned when the tenant's rule does not let a
// factor open the vault: the factor is refused at enrollment, rotation and
// recovery, and a session opened with it reaches no personal entry.
var ErrVaultFactorNotAllowed = errors.New("staticpw: the tenant's rule does not allow this factor")

// errUnknownFactorRule is returned when the rule function answers a value
// this package does not know.
var errUnknownFactorRule = errors.New("staticpw: unknown vault factor rule")

// errNilMakerRoot is returned when the makers' roots hold a certificate that
// is nil.
var errNilMakerRoot = errors.New("staticpw: a maker's root is nil")

// WithVaultFactorRule sets the function that returns a tenant's rule. It is
// called with the tenant's name at each call on a personal vault, so a change
// reaches the sessions already open. An error, or a value that is no
// FactorRule, refuses the call: it is never read as FactorRuleAny. Without a
// function every tenant's rule is FactorRuleAny.
func WithVaultFactorRule(rule func(ctx context.Context, tenantID string) (FactorRule, error)) Option {
	return func(m *TenantPasswordStoreManager) { m.factorRule = rule }
}

// WithAuthenticatorMakerRoots sets the store holding the makers' roots
// (truststore.PurposeAuthenticatorMaker) that a key's evidence is verified
// against. Without it no evidence verifies, so under FactorRuleKeyWithPIN no
// factor passes.
func WithAuthenticatorMakerRoots(roots truststore.PurposeLister) Option {
	return func(m *TenantPasswordStoreManager) { m.makerRoots = roots }
}

// keyUseRecord is what the server found when it verified a factor's evidence.
// It is stored with the factor and is not part of VaultFactorInfo: no client
// writes it.
type keyUseRecord struct {
	Format          string    `json:"format"`
	NeedsPIN        bool      `json:"needs_pin"`
	RootFingerprint string    `json:"root"`
	VerifiedAt      time.Time `json:"verified_at"`

	// Tag binds the record to its tenant, user and factor
	// (vaultKeyring.keyUseTag).
	Tag []byte `json:"tag,omitempty"`
	// bound is set once Tag was checked with the user's DEK. It is never
	// stored, so a record nobody checked does not count.
	bound bool
}

// evidenceFormat returns the format of evidence that speaks for a factor of
// type t, or "" when none does.
func evidenceFormat(t FactorType) string {
	switch t {
	case FactorPIV:
		return keyuse.FormatPIV
	case FactorPasskey:
		return keyuse.FormatWebAuthn
	default:
		return ""
	}
}

// factorPolicy is a tenant's rule with the makers' roots filed, as one call
// read them.
type factorPolicy struct {
	rule  FactorRule
	roots map[string]struct{} // fingerprints; read under FactorRuleKeyWithPIN only
}

// factorPolicy reads tenantID's rule and the roots it needs.
func (m *TenantPasswordStoreManager) factorPolicy(ctx context.Context, tenantID string) (*factorPolicy, error) {
	if m.factorRule == nil {
		return &factorPolicy{rule: FactorRuleAny}, nil
	}
	rule, err := m.factorRule(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("staticpw: read the vault factor rule: %w", err)
	}
	switch rule {
	case FactorRuleAny:
		return &factorPolicy{rule: rule}, nil
	case FactorRuleKeyWithPIN:
	default:
		return nil, fmt.Errorf("%w: %q", errUnknownFactorRule, string(rule))
	}
	return m.keyWithPINPolicy()
}

// keyWithPINPolicy is the policy of FactorRuleKeyWithPIN over the roots filed
// now.
func (m *TenantPasswordStoreManager) keyWithPINPolicy() (*factorPolicy, error) {
	policy := &factorPolicy{rule: FactorRuleKeyWithPIN, roots: map[string]struct{}{}}
	if m.makerRoots == nil {
		return policy, nil
	}
	certs, err := m.makerRoots.CertificatesByPurpose(truststore.PurposeAuthenticatorMaker)
	if err != nil {
		return nil, fmt.Errorf("staticpw: read the authenticator makers' roots: %w", err)
	}
	for _, cert := range certs {
		if cert == nil {
			return nil, fmt.Errorf("staticpw: read the authenticator makers' roots: %w", errNilMakerRoot)
		}
		policy.roots[truststore.Fingerprint(cert)] = struct{}{}
	}
	return policy, nil
}

// passes reports whether a factor of type t with the record use opens the
// vault. The root is looked up in the roots filed now, so a factor whose
// maker was withdrawn does not pass.
func (p *factorPolicy) passes(t FactorType, use *keyUseRecord) bool {
	if p.rule == FactorRuleAny {
		return true
	}
	if use == nil || !use.NeedsPIN || use.Format != evidenceFormat(t) {
		return false
	}
	_, filed := p.roots[use.RootFingerprint]
	return filed
}

// allows is passes for a stored factor. A record that is not bound to the
// factor counts as none.
func (p *factorPolicy) allows(f *vaultFactor) bool {
	if p.rule == FactorRuleAny {
		return true
	}
	return f != nil && f.KeyUse != nil && f.KeyUse.bound && p.passes(f.Type, f.KeyUse)
}

// keepsPassing reports whether a factor that passes remains among factors
// once id is removed, or none passed that id could take away.
func (p *factorPolicy) keepsPassing(factors []*vaultFactor, id string) bool {
	removesPassing := false
	for _, f := range factors {
		if !p.allows(f) {
			continue
		}
		if f.ID != id {
			return true
		}
		removesPassing = true
	}
	return !removesPassing
}

// admit verifies the evidence cred carries and returns the record to keep
// with the factor. Under FactorRuleAny evidence that does not verify leaves
// the factor without a record; under FactorRuleKeyWithPIN a credential that
// does not pass is ErrVaultFactorNotAllowed.
func (m *TenantPasswordStoreManager) admit(ctx context.Context, policy *factorPolicy, cred VaultCredential) (*keyUseRecord, error) {
	use, err := m.verifyKeyUse(ctx, cred)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if policy.passes(cred.Type, use) {
		return use, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVaultFactorNotAllowed, err)
	}
	return nil, ErrVaultFactorNotAllowed
}

// betterEvidence returns the record of cred's evidence when it passes
// FactorRuleKeyWithPIN and stored, the factor its key is already enrolled as,
// does not. Otherwise it returns nil: cred brings nothing stored lacks.
func (m *TenantPasswordStoreManager) betterEvidence(ctx context.Context, stored *vaultFactor, cred VaultCredential) (*keyUseRecord, error) {
	use, err := m.verifyKeyUse(ctx, cred)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil || use == nil {
		return nil, nil
	}
	strict, err := m.keyWithPINPolicy()
	if err != nil {
		return nil, err
	}
	if !strict.passes(cred.Type, use) || strict.allows(stored) {
		return nil, nil
	}
	return use, nil
}

// verifyKeyUse verifies the evidence cred carries about its key. It returns
// nil when cred carries none that speaks for its type.
func (m *TenantPasswordStoreManager) verifyKeyUse(ctx context.Context, cred VaultCredential) (*keyUseRecord, error) {
	format := evidenceFormat(cred.Type)
	if cred.Attestation == nil || format == "" || cred.Attestation.Format != format {
		return nil, nil
	}
	enrolled := keyuse.EnrolledKey{CredentialID: cred.CredentialID, RelyingParty: m.passkeyRP}
	if cred.Type.IsKeyFactor() {
		pub, _, err := vaultkey.ParsePublicKey(cred.PublicKey, cred.Certificate)
		if err != nil {
			return nil, &VaultKeyError{Err: err}
		}
		enrolled = keyuse.EnrolledKey{PublicKey: pub}
	}
	verifier, err := keyuse.NewVerifier(m.makerRoots)
	if err != nil {
		return nil, err
	}
	result, err := verifier.Verify(ctx, *cred.Attestation, enrolled)
	if err != nil {
		return nil, err
	}
	return &keyUseRecord{
		Format:          result.Format,
		NeedsPIN:        result.NeedsPIN,
		RootFingerprint: result.RootFingerprint,
		VerifiedAt:      result.VerifiedAt,
	}, nil
}

// sessionPolicy reads tenantID's rule and reports whether session passes it.
func (m *TenantPasswordStoreManager) sessionPolicy(ctx context.Context, tenantID string, session *userSession) (*factorPolicy, bool, error) {
	policy, err := m.factorPolicy(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	passes := policy.allows(session.openedWith)
	return policy, passes, nil
}

// entryGate returns the check a personal store asks before each operation:
// the tenant's rule as it is at that moment, for the factor session was
// opened with. The store outlives the call that resolved it, so the check
// does not end with ctx.
func (m *TenantPasswordStoreManager) entryGate(ctx context.Context, tenantID string, session *userSession) func() error {
	if m.factorRule == nil {
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	return func() error {
		_, passes, err := m.sessionPolicy(ctx, tenantID, session)
		if err != nil {
			return err
		}
		if !passes {
			return ErrVaultFactorNotAllowed
		}
		return nil
	}
}
