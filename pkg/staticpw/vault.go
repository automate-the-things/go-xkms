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

package staticpw

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aesgcm"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/vaultkey"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// The personal vault.
//
// Each user's personal entries are encrypted with a random per-user data key
// (DEK) that never changes. The DEK is stored only wrapped, once per factor
// the user enrolled:
//
//   - passphrase: KEK = the password hasher's key (pkg/crypto/kdf): Argon2id,
//     or PBKDF2 in FIPS mode. The factor stores the derivation record, which
//     is also additional data of the wrapped DEK;
//   - passkey: KEK = HKDF-SHA256(hmac-secret output, salt), where the output
//     is the FIDO2 hmac-secret (WebAuthn PRF) the user's authenticator
//     evaluates over the factor's PRFSalt;
//   - recovery: KEK = HKDF-SHA256(recovery code, salt). The code is issued on
//     first enrollment, shown once, and replaced every time it is used;
//   - piv, certificate, tpm (key factors): KEK = HKDF-SHA256(secret, salt),
//     where the secret is drawn at enrollment by sealing to the factor's
//     public key (pkg/vaultkey: ECDH-ES or RSA-OAEP-256). The server keeps
//     only the sealed form; the holder of the private key recovers the
//     secret and presents it. The server cannot unlock alone, and the DEK
//     never leaves it.
//
// The wrapped DEKs live in the tenant barrier, so reading a personal entry
// needs both the tenant barrier and one of the user's own factors: the
// tenant key alone unwraps nothing.

// VaultFeature is the keyspace feature holding the vault keyrings, one record
// per user: "{tenant}/staticpw-vault/users/{subject}/factors".
const VaultFeature = "staticpw-vault"

// FactorType is the kind of credential a vault factor wraps the DEK under.
type FactorType string

// Factor types.
const (
	// FactorPassphrase is a passphrase the user chose.
	FactorPassphrase FactorType = "passphrase"
	// FactorPasskey is a FIDO2 credential with the hmac-secret extension.
	FactorPasskey FactorType = "passkey"
	// FactorRecovery is the one-time recovery code.
	FactorRecovery FactorType = "recovery"
	// FactorPIV is the key in a PIV card's key-management slot (9d).
	FactorPIV FactorType = "piv"
	// FactorCertificate is a client certificate's key, held in software,
	// on a PKCS#11 token or in a TPM.
	FactorCertificate FactorType = "certificate"
	// FactorTPM is a TPM key under a named TPM policy: it opens only on
	// that machine, in the state the policy expects.
	FactorTPM FactorType = "tpm"
)

// IsKeyFactor reports whether t is a key factor: one whose secret is
// sealed to a public key (piv, certificate, tpm).
func (t FactorType) IsKeyFactor() bool {
	return t == FactorPIV || t == FactorCertificate || t == FactorTPM
}

// Vault parameters.
const (
	// MinPassphraseLength is the shortest passphrase a factor accepts: NIST
	// SP 800-63B's minimum for a user-chosen memorized secret.
	MinPassphraseLength = 8

	// PasskeySecretLength is the length of an hmac-secret (PRF) output for
	// one salt.
	PasskeySecretLength = 32

	// PRFSaltLength is the length of the salt the authenticator evaluates
	// hmac-secret over.
	PRFSaltLength = 32

	dekLength          = 32
	kdfSaltLength      = 16
	recoveryCodeBytes  = 20 // 160 bits
	recoveryGroupWidth = 4
	factorIDBytes      = 8
	factorsSegment     = "factors"
	wrapAADPrefix      = "xkms/staticpw/vault/v1"
	passkeyHKDFInfo    = "xkms/staticpw/vault/v1/passkey"
	recoveryHKDFInfo   = "xkms/staticpw/vault/v1/recovery"
	keyHKDFInfo        = "xkms/staticpw/vault/v1/key"
	keyUseHKDFInfo     = "xkms/staticpw/vault/v1/key-use"
)

// Vault errors.
var (
	// ErrVaultNotInitialized is returned when a user with no enrolled factor
	// unlocks or manages factors. The first enrollment initializes the vault.
	ErrVaultNotInitialized = errors.New("staticpw: personal vault has no enrolled factor")

	// ErrVaultCredentialRejected is returned when a presented credential
	// unwraps no factor: a wrong passphrase, an unknown passkey, a wrong
	// hmac-secret output or a wrong recovery code.
	ErrVaultCredentialRejected = errors.New("staticpw: credential rejected")

	// ErrVaultInvalidCredential is returned for a malformed credential: an
	// unknown factor type, a passphrase shorter than MinPassphraseLength, an
	// hmac-secret output or PRF salt of the wrong length, or a passkey
	// without a credential ID.
	ErrVaultInvalidCredential = errors.New("staticpw: invalid credential")

	// ErrVaultFactorNotFound is returned when a factor ID names no factor.
	ErrVaultFactorNotFound = errors.New("staticpw: vault factor not found")

	// ErrVaultLastFactor is returned when removing a factor would leave the
	// user with no passphrase or passkey.
	ErrVaultLastFactor = errors.New("staticpw: cannot remove the last unlock factor")

	// ErrVaultRecoveryFactor is returned when the recovery factor is named
	// where a passphrase or passkey is required: it is managed by recovery
	// alone.
	ErrVaultRecoveryFactor = errors.New("staticpw: the recovery code is not a removable or rotatable factor")

	// ErrVaultPasskeyExists is returned when a passkey credential ID is
	// already enrolled.
	ErrVaultPasskeyExists = errors.New("staticpw: passkey already enrolled")

	// ErrVaultKeyExists is returned when a key factor's key is already
	// enrolled.
	ErrVaultKeyExists = errors.New("staticpw: this key is already enrolled")

	// ErrVaultPasskeyUnavailable is returned when a passkey is enrolled on
	// a deployment with no WebAuthn relying party configured: a passkey is
	// scoped to the console's domain, so without one it could not unlock
	// from a browser.
	ErrVaultPasskeyUnavailable = errors.New("staticpw: passkeys need the server's WebAuthn relying party (webauthn.rp_id) configured")

	// ErrVaultRelyingPartyMismatch is returned when a passkey enrollment
	// names a relying party other than the server's.
	ErrVaultRelyingPartyMismatch = errors.New("staticpw: the passkey was created for another relying party")
)

// errVaultNoKeyDerivation is returned for a stored passphrase factor that
// names no key derivation: a layout this package does not read.
var errVaultNoKeyDerivation = errors.New("staticpw: the passphrase factor names no key derivation: its layout is not supported, enroll the passphrase again")

// VaultCredential is a factor a user presents to unlock, enroll or recover.
type VaultCredential struct {
	// Type is the factor type.
	Type FactorType

	// Secret is the passphrase, the hmac-secret output, or the recovery
	// code, sealed in protected memory. It is opened only to derive a
	// factor's key-encryption key (kek) or to check its length (validate).
	Secret *secure.Secret

	// CredentialID identifies a passkey.
	CredentialID []byte

	// PRFSalt is the salt a passkey's hmac-secret was evaluated over. It is
	// required when enrolling a passkey and ignored otherwise: an enrolled
	// passkey's salt is read from its factor (VaultFactorInfo.PRFSalt).
	PRFSalt []byte

	// Label names an enrolled factor for the user ("laptop key").
	Label string

	// RelyingParty is the WebAuthn relying party ID a passkey was created
	// for. Required to enroll a passkey: it must be the server's.
	RelyingParty string

	// PublicKey (PKIX DER) or Certificate (DER) is the key a key factor is
	// enrolled with. A certificate factor needs Certificate.
	PublicKey   []byte
	Certificate []byte

	// KeyFingerprint selects the key factor a credential unlocks with
	// (VaultFactorInfo.KeyFingerprint).
	KeyFingerprint string

	// KeyRef records, at enrollment, where the client keeps a key factor's
	// private key, so any client can find it again.
	KeyRef VaultKeyRef

	// Attestation is, at enrollment, the evidence that the factor's key can
	// be used only with its PIN; nil when the client has none. The server
	// verifies it and keeps its own finding, never the client's word.
	Attestation *keyuse.Evidence
}

// VaultKeyRef is where a key factor's private key lives on the client: the
// xkms backend holding it, its key ID there, and for a TPM key the named
// TPM policy it is bound to. It is a hint for selecting the token; the
// fingerprint is what proves the key.
type VaultKeyRef struct {
	Backend   string `json:"backend,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	TPMPolicy string `json:"tpm_policy,omitempty"`
}

// VaultFactorInfo is the public description of a factor: no key material.
type VaultFactorInfo struct {
	ID           string     `json:"id"`
	Type         FactorType `json:"type"`
	Label        string     `json:"label,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	CredentialID []byte     `json:"credential_id,omitempty"`
	PRFSalt      []byte     `json:"prf_salt,omitempty"`

	// RelyingParty is the relying party ID a passkey was created for;
	// every client evaluates the passkey for this ID.
	RelyingParty string `json:"rp_id,omitempty"`

	// Key factors: the key's fingerprint (vaultkey.Fingerprint), the sealed
	// secret (KeyAlgorithm, KeyChallenge), its key-check value, where the
	// client keeps the key, and a certificate's subject for display.
	KeyFingerprint     string      `json:"key_fingerprint,omitempty"`
	KeyAlgorithm       string      `json:"key_algorithm,omitempty"`
	KeyChallenge       []byte      `json:"key_challenge,omitempty"`
	KeyCheck           []byte      `json:"key_check,omitempty"`
	KeyRef             VaultKeyRef `json:"key_ref,omitzero"`
	CertificateSubject string      `json:"certificate_subject,omitempty"`
}

// vaultFactor is a factor as stored: its public description, the KDF input
// and the DEK wrapped under the factor's key. A passphrase factor's KDF input
// is Derivation, which holds its salt; every other factor's is Salt. KeyUse
// is what the server found in the factor's evidence, nil when none verified; it
// counts only once checkKeyUse found it bound to the factor.
type vaultFactor struct {
	VaultFactorInfo
	Salt       []byte                 `json:"salt,omitempty"`
	Derivation *kdf.PasswordKeyParams `json:"derivation,omitempty"`
	WrappedDEK []byte                 `json:"wrapped_dek"`
	KeyUse     *keyUseRecord          `json:"key_use,omitempty"`
}

// validate checks a credential's shape for its type. Enrollment also needs
// a passkey's PRF salt.
func (c VaultCredential) validate(ctx context.Context, enrolling bool) error {
	secretLen, err := secretSize(ctx, c.Secret)
	if err != nil {
		return err
	}
	switch c.Type {
	case FactorPassphrase:
		if secretLen < MinPassphraseLength {
			return ErrVaultInvalidCredential
		}
	case FactorPasskey:
		if len(c.CredentialID) == 0 || secretLen != PasskeySecretLength {
			return ErrVaultInvalidCredential
		}
		if enrolling && len(c.PRFSalt) != PRFSaltLength {
			return ErrVaultInvalidCredential
		}
	case FactorRecovery:
		if enrolling {
			return ErrVaultRecoveryFactor
		}
		if secretLen == 0 {
			return ErrVaultInvalidCredential
		}
	case FactorPIV, FactorCertificate, FactorTPM:
		if enrolling {
			if c.Type == FactorCertificate && len(c.Certificate) == 0 {
				return ErrVaultInvalidCredential
			}
			if _, err := c.keyFingerprint(); err != nil {
				return err
			}
			return nil
		}
		if c.KeyFingerprint == "" || secretLen != vaultkey.SecretLength {
			return ErrVaultInvalidCredential
		}
	default:
		return ErrVaultInvalidCredential
	}
	return nil
}

// keyFingerprint parses an enrolling key factor's key and returns its
// fingerprint. An unparsable or unsupported key is an invalid credential.
func (c VaultCredential) keyFingerprint() (string, error) {
	pub, _, err := vaultkey.ParsePublicKey(c.PublicKey, c.Certificate)
	if err != nil {
		return "", &VaultKeyError{Err: err}
	}
	return vaultkey.Fingerprint(pub)
}

// VaultKeyError reports a key factor whose key cannot be enrolled: it does
// not parse, or it is not RSA (2048 bits or more) or EC P-256/P-384/P-521.
// It matches ErrVaultInvalidCredential.
type VaultKeyError struct {
	Err error
}

// Error implements the error interface.
func (e *VaultKeyError) Error() string { return "staticpw: key factor: " + e.Err.Error() }

// Unwrap returns the vaultkey failure.
func (e *VaultKeyError) Unwrap() error { return e.Err }

// Is matches ErrVaultInvalidCredential, so every transport maps it as a
// malformed credential.
func (e *VaultKeyError) Is(target error) bool { return target == ErrVaultInvalidCredential }

// secretSize returns the length of the plaintext secret holds, or 0 when
// secret is nil (no credential presented).
func secretSize(ctx context.Context, secret *secure.Secret) (int, error) {
	if secret == nil {
		return 0, nil
	}
	buf, err := secret.Open(ctx)
	if err != nil {
		return 0, &VaultCryptoError{Op: "open", Err: err}
	}
	defer buf.Destroy()
	return buf.Size(), nil
}

// errKeyringChanged is returned when a keyring is no longer the one a change
// was decided on. changeVault decides the change again.
var errKeyringChanged = errors.New("staticpw: the vault keyring changed concurrently")

// vaultKeyring persists one user's factors in the tenant's password record
// table. All factors are in one record, and every change replaces exactly the
// record it was decided on, so two servers over one store cannot each take
// away a factor the other counted on.
type vaultKeyring struct {
	records  *records
	dir      string
	tenantID string
	subject  string
	hasher   *kdf.PasswordHasher
}

// newVaultKeyring returns subject's keyring in tenantID over the record
// table of daos.
func newVaultKeyring(daos *qrdbsdk.DAOFactory, tenantID, subject string) (*vaultKeyring, error) {
	prefix, err := scope.PersonalPrefix(tenantID, VaultFeature, subject)
	if err != nil {
		return nil, err
	}
	t, err := openRecords(daos)
	if err != nil {
		return nil, err
	}
	return &vaultKeyring{
		records:  t,
		dir:      prefix,
		tenantID: tenantID,
		subject:  subject,
		hasher:   kdf.NewFIPSAwareHasher(),
	}, nil
}

// keyringState is a keyring as one read found it.
type keyringState struct {
	record  *record // nil when nothing is stored
	factors []*vaultFactor
}

// path returns the path of the keyring's record.
func (k *vaultKeyring) path() string { return k.dir + factorsSegment }

// load reads the keyring, its factors oldest first.
func (k *vaultKeyring) load(ctx context.Context) (*keyringState, error) {
	r, err := k.records.load(ctx, k.path())
	if err != nil {
		return nil, &VaultStoreError{Op: "get", Key: k.path(), Err: err}
	}
	state := &keyringState{record: r}
	if r == nil {
		return state, nil
	}
	if err := json.Unmarshal(r.Body, &state.factors); err != nil {
		return nil, &VaultStoreError{Op: "decode", Key: r.Path, Err: err}
	}
	sort.Slice(state.factors, func(i, j int) bool {
		a, b := state.factors[i], state.factors[j]
		if a.CreatedAt.Equal(b.CreatedAt) {
			return a.ID < b.ID
		}
		return a.CreatedAt.Before(b.CreatedAt)
	})
	return state, nil
}

// save stores factors as the keyring in place of read, or reports
// errKeyringChanged when the stored keyring is no longer read.
func (k *vaultKeyring) save(ctx context.Context, read *keyringState, factors []*vaultFactor) error {
	data, err := json.Marshal(factors)
	if err != nil {
		return &VaultStoreError{Op: "encode", Key: k.path(), Err: err}
	}
	next := &record{Path: k.path(), Dir: k.dir, Body: data}
	var saved bool
	if read.record == nil {
		saved, err = k.records.create(ctx, next)
	} else {
		saved, err = k.records.swap(ctx, read.record, next)
	}
	if err != nil {
		return &VaultStoreError{Op: "put", Key: k.path(), Err: err}
	}
	if !saved {
		return errKeyringChanged
	}
	return nil
}

// withoutFactor returns factors without the one named id.
func withoutFactor(factors []*vaultFactor, id string) []*vaultFactor {
	return slices.DeleteFunc(slices.Clone(factors), func(f *vaultFactor) bool { return f.ID == id })
}

// aad binds f's wrapped DEK to its tenant, user and factor, so a wrap copied
// to another user or factor does not open, and to a passphrase factor's
// derivation record.
func (k *vaultKeyring) aad(f *vaultFactor) ([]byte, error) {
	aad := []byte(wrapAADPrefix + "|" + k.tenantID + "|" + k.subject + "|" + f.ID)
	if f.Derivation == nil {
		return aad, nil
	}
	derivation, err := json.Marshal(f.Derivation)
	if err != nil {
		return nil, &VaultCryptoError{Op: "kdf", Err: err}
	}
	return append(append(aad, '|'), derivation...), nil
}

// wrap builds a new factor of cred's type wrapping dek.
func (k *vaultKeyring) wrap(ctx context.Context, cred VaultCredential, dek []byte) (*vaultFactor, error) {
	id, err := randomHex(factorIDBytes)
	if err != nil {
		return nil, err
	}
	return k.wrapAs(ctx, id, time.Now().UTC(), cred, dek)
}

// wrapAs builds the factor id of cred's type wrapping dek.
func (k *vaultKeyring) wrapAs(ctx context.Context, id string, createdAt time.Time, cred VaultCredential, dek []byte) (*vaultFactor, error) {
	f := &vaultFactor{
		VaultFactorInfo: VaultFactorInfo{ID: id, Type: cred.Type, Label: cred.Label, CreatedAt: createdAt},
	}
	var err error
	if cred.Type == FactorPassphrase {
		if f.Derivation, err = k.hasher.NewKeyParams(); err != nil {
			return nil, &VaultCryptoError{Op: "random", Err: err}
		}
	} else if f.Salt, err = randomBytes(kdfSaltLength); err != nil {
		return nil, err
	}
	secret := cred.Secret
	switch {
	case cred.Type == FactorPasskey:
		f.CredentialID = append([]byte(nil), cred.CredentialID...)
		f.PRFSalt = append([]byte(nil), cred.PRFSalt...)
		f.RelyingParty = cred.RelyingParty
	case cred.Type.IsKeyFactor():
		sealed, err := sealKeyFactor(f, cred)
		if err != nil {
			return nil, err
		}
		// NewSecret wipes sealed; only its sealed form is stored.
		keySecret, err := secure.NewSecret(ctx, sealed)
		if err != nil {
			return nil, &VaultCryptoError{Op: "seal", Err: err}
		}
		defer keySecret.Destroy()
		secret = keySecret
	}
	aad, err := k.aad(f)
	if err != nil {
		return nil, err
	}
	kek, err := f.kek(ctx, k.hasher, secret)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	f.WrappedDEK, err = aesgcm.EncryptWithAAD(kek, dek, aad)
	if err != nil {
		return nil, &VaultCryptoError{Op: "wrap", Err: err}
	}
	return f, nil
}

// unwrap returns the DEK f wraps, or ErrVaultCredentialRejected when secret
// is not f's.
func (k *vaultKeyring) unwrap(ctx context.Context, f *vaultFactor, secret *secure.Secret) ([]byte, error) {
	aad, err := k.aad(f)
	if err != nil {
		return nil, err
	}
	kek, err := f.kek(ctx, k.hasher, secret)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	dek, err := aesgcm.DecryptWithAAD(kek, f.WrappedDEK, aad)
	if err != nil {
		return nil, ErrVaultCredentialRejected
	}
	return dek, nil
}

// enroll builds a factor of cred's type wrapping dek, with use, the server's
// finding about cred, bound to it.
func (k *vaultKeyring) enroll(ctx context.Context, cred VaultCredential, use *keyUseRecord, dek []byte) (*vaultFactor, error) {
	f, err := k.wrap(ctx, cred, dek)
	if err != nil {
		return nil, err
	}
	return f, k.bindKeyUse(f, use, dek)
}

// replace builds the factor that stands in the place of old, with cred's key
// and use. It keeps old's ID and creation time, and its label when cred
// brings none.
func (k *vaultKeyring) replace(ctx context.Context, old *vaultFactor, cred VaultCredential, use *keyUseRecord, dek []byte) (*vaultFactor, error) {
	if cred.Label == "" {
		cred.Label = old.Label
	}
	f, err := k.wrapAs(ctx, old.ID, old.CreatedAt, cred, dek)
	if err != nil {
		return nil, err
	}
	return f, k.bindKeyUse(f, use, dek)
}

// bindKeyUse gives f the record use, bound to it; nil leaves f without one.
func (k *vaultKeyring) bindKeyUse(f *vaultFactor, use *keyUseRecord, dek []byte) error {
	if use == nil {
		return nil
	}
	var err error
	bound := *use
	// The tag covers the time as it is read back from the store.
	bound.VerifiedAt = use.VerifiedAt.UTC().Round(0)
	f.KeyUse = &bound
	if bound.Tag, err = k.keyUseTag(f, dek); err != nil {
		return err
	}
	bound.bound = true
	return nil
}

// checkKeyUse marks the record of each of factors that is the one the server
// bound to that factor. dek is the user's DEK. A record that was changed, or
// copied from another factor, user or tenant, stays unmarked.
func (k *vaultKeyring) checkKeyUse(factors []*vaultFactor, dek []byte) error {
	for _, f := range factors {
		if f.KeyUse == nil {
			continue
		}
		tag, err := k.keyUseTag(f, dek)
		if err != nil {
			return err
		}
		f.KeyUse.bound = hmac.Equal(tag, f.KeyUse.Tag)
	}
	return nil
}

// keyUseTag authenticates f's record under a key derived from the DEK: an
// HMAC-SHA256 over the tenant, the user, the factor with its key, and the
// record. The additional data of the wrapped DEK would not do: it is checked
// with the factor's own secret, and the rule also judges the factors the user
// did not present.
func (k *vaultKeyring) keyUseTag(f *vaultFactor, dek []byte) ([]byte, error) {
	record := *f.KeyUse
	record.Tag = nil
	message, err := json.Marshal(struct {
		Tenant         string       `json:"tenant"`
		User           string       `json:"user"`
		Factor         string       `json:"factor"`
		Type           FactorType   `json:"type"`
		CredentialID   []byte       `json:"credential_id"`
		KeyFingerprint string       `json:"key_fingerprint"`
		Record         keyUseRecord `json:"record"`
	}{k.tenantID, k.subject, f.ID, f.Type, f.CredentialID, f.KeyFingerprint, record})
	if err != nil {
		return nil, &VaultCryptoError{Op: "encode key use", Err: err}
	}
	key, err := hkdfKey(dek, nil, keyUseHKDFInfo)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil), nil
}

// sealKeyFactor records a key factor's key on f and draws its secret, sealed
// to the key (vaultkey.Seal). It returns the secret, which the caller wraps
// the DEK with and then zeroes: only its sealed form is stored.
func sealKeyFactor(f *vaultFactor, cred VaultCredential) ([]byte, error) {
	pub, cert, err := vaultkey.ParsePublicKey(cred.PublicKey, cred.Certificate)
	if err != nil {
		return nil, &VaultKeyError{Err: err}
	}
	fingerprint, err := vaultkey.Fingerprint(pub)
	if err != nil {
		return nil, &VaultKeyError{Err: err}
	}
	sealed, err := vaultkey.Seal(pub)
	if err != nil {
		return nil, &VaultCryptoError{Op: "seal key factor", Err: err}
	}
	secret, err := sealed.TakeSecret()
	if err != nil {
		return nil, &VaultCryptoError{Op: "take key factor secret", Err: err}
	}
	f.KeyFingerprint = fingerprint
	f.KeyAlgorithm = sealed.Algorithm
	f.KeyChallenge = sealed.Challenge
	f.KeyCheck = sealed.Check
	f.KeyRef = cred.KeyRef
	if cert != nil {
		f.CertificateSubject = cert.Subject.String()
	}
	return secret, nil
}

// kek derives the factor's key-encryption key from secret, opening it only
// for the duration of the derivation.
func (f *vaultFactor) kek(ctx context.Context, hasher *kdf.PasswordHasher, secret *secure.Secret) ([]byte, error) {
	if secret == nil {
		return nil, &VaultCryptoError{Op: "kdf", Err: ErrVaultInvalidCredential}
	}
	buf, err := secret.Open(ctx)
	if err != nil {
		return nil, &VaultCryptoError{Op: "open", Err: err}
	}
	defer buf.Destroy()

	var (
		kek    []byte
		kekErr error
	)
	if err := buf.WithBytes(func(plaintext []byte) error {
		kek, kekErr = f.deriveKEK(hasher, plaintext)
		return nil
	}); err != nil {
		return nil, &VaultCryptoError{Op: "open", Err: err}
	}
	return kek, kekErr
}

// deriveKEK derives the factor's key-encryption key from its plaintext secret.
// It runs inside the secret's borrow and allocates no protected memory.
func (f *vaultFactor) deriveKEK(hasher *kdf.PasswordHasher, plaintext []byte) ([]byte, error) {
	switch f.Type {
	case FactorPassphrase:
		if f.Derivation == nil {
			return nil, &VaultCryptoError{Op: "kdf", Err: errVaultNoKeyDerivation}
		}
		kek, err := hasher.DeriveKeyFromParams(plaintext, f.Derivation)
		if err != nil {
			return nil, &VaultCryptoError{Op: "kdf", Err: err}
		}
		return kek, nil
	case FactorPasskey:
		return hkdfKey(plaintext, f.Salt, passkeyHKDFInfo)
	case FactorRecovery:
		return hkdfKey(plaintext, f.Salt, recoveryHKDFInfo)
	case FactorPIV, FactorCertificate, FactorTPM:
		return hkdfKey(plaintext, f.Salt, keyHKDFInfo+"|"+f.KeyFingerprint)
	default:
		return nil, ErrVaultInvalidCredential
	}
}

// hkdfKey derives an AES-256 key with HKDF-SHA256.
func hkdfKey(secret, salt []byte, info string) ([]byte, error) {
	// crypto/hkdf returns the FIPS module's refusal of a secret shorter than
	// 112 bits under GODEBUG=fips140=only as an error, where x/crypto/hkdf
	// panics on it.
	key, err := hkdf.Key(sha256.New, secret, salt, info, aesgcm.KeySize)
	if err != nil {
		return nil, &VaultCryptoError{Op: "hkdf", Err: err}
	}
	return key, nil
}

// newRecoveryCode returns a fresh recovery code for display ("ABCD-EFGH-…",
// 160 bits) and its normalized secret, sealed in protected memory.
func newRecoveryCode(ctx context.Context) (display string, secret *secure.Secret, err error) {
	raw, err := randomBytes(recoveryCodeBytes)
	if err != nil {
		return "", nil, err
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	sealed, err := secure.NewSecret(ctx, []byte(encoded))
	if err != nil {
		return "", nil, &VaultCryptoError{Op: "seal", Err: err}
	}
	return groupRecoveryCode(encoded), sealed, nil
}

// groupRecoveryCode returns the display form of a recovery code's secret.
func groupRecoveryCode(encoded string) string {
	groups := make([]string, 0, len(encoded)/recoveryGroupWidth+1)
	for i := 0; i < len(encoded); i += recoveryGroupWidth {
		groups = append(groups, encoded[i:min(i+recoveryGroupWidth, len(encoded))])
	}
	return strings.Join(groups, "-")
}

// normalizeRecoveryCode returns the secret of a recovery code as the user
// typed it: case, spaces and dashes are ignored.
func normalizeRecoveryCode(code []byte) []byte {
	var b strings.Builder
	for _, r := range strings.ToUpper(string(code)) {
		if r == '-' || r == ' ' {
			continue
		}
		b.WriteRune(r)
	}
	return []byte(b.String())
}

// ParseRecoveryCode returns the secret of a recovery code, normalized as
// RecoverVault does, and whether code has the exact form a vault issues:
// 160 bits of upper-case base32 in groups of four joined by "-". A code the
// user typed may lack that form and still be right.
func ParseRecoveryCode(code string) (secret []byte, asIssued bool) {
	secret = normalizeRecoveryCode([]byte(code))
	// The decoder skips line breaks, so the length is checked as well.
	encoding := base32.StdEncoding.WithPadding(base32.NoPadding)
	raw, err := encoding.DecodeString(string(secret))
	defer clear(raw)
	asIssued = err == nil && len(raw) == recoveryCodeBytes &&
		len(secret) == encoding.EncodedLen(recoveryCodeBytes) &&
		groupRecoveryCode(string(secret)) == code
	return secret, asIssued
}

// randomBytes returns n cryptographically random bytes.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, &VaultCryptoError{Op: "random", Err: err}
	}
	return b, nil
}

// randomHex returns n random bytes, hex encoded.
func randomHex(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// VaultStoreError wraps a failure reading or writing a vault keyring.
type VaultStoreError struct {
	Op  string
	Key string
	Err error
}

// Error implements the error interface.
func (e *VaultStoreError) Error() string {
	return "staticpw: vault keyring " + e.Op + " " + e.Key + ": " + e.Err.Error()
}

// Unwrap returns the underlying failure.
func (e *VaultStoreError) Unwrap() error { return e.Err }

// VaultCryptoError wraps a key-derivation or wrapping failure.
type VaultCryptoError struct {
	Op  string
	Err error
}

// Error implements the error interface.
func (e *VaultCryptoError) Error() string {
	return "staticpw: vault " + e.Op + ": " + e.Err.Error()
}

// Unwrap returns the underlying failure.
func (e *VaultCryptoError) Unwrap() error { return e.Err }
