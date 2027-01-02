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

// Package migration plans the move of many keys from one key backend to
// another (docs/SPEC.md key-migration). A plan is a stored record that says
// for each selected key how it moves; making one changes no key.
//
// The package decides over facts its caller reads from the backends
// (pkg/xkms PlanKeyMigration) and calls no backend itself.
package migration

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Form is how a key moves.
type Form string

const (
	// FormCopy moves the key itself: its source may release it and its
	// destination may take it (the rules of CopyKey).
	FormCopy Form = "copy"

	// FormRenew makes a new version of the key in the destination; the old
	// version stays in the source for verification and decryption.
	FormRenew Form = "renew"

	// FormNotMovable leaves the key where it is, for the entry's Reason.
	FormNotMovable Form = "not movable"
)

// Algorithm names a key algorithm. In a selector an empty field matches
// every value.
type Algorithm struct {
	// Name is RSA, ECDSA, Ed25519, X25519, the name of a symmetric
	// algorithm ("aes256-gcm") or of a post-quantum parameter set.
	Name string `json:"name"`

	// KeySize is the modulus length of an RSA key, in bits.
	KeySize int `json:"key_size,omitempty"`

	// Curve is the NIST name of an ECDSA key's curve ("P-256").
	Curve string `json:"curve,omitempty"`
}

// String returns the algorithm for a reader: "RSA 2048", "ECDSA P-256".
func (a Algorithm) String() string {
	parts := []string{a.Name}
	if a.Name == "" {
		parts[0] = "unknown algorithm"
	}
	if a.KeySize != 0 {
		parts = append(parts, strconv.Itoa(a.KeySize))
	}
	if a.Curve != "" {
		parts = append(parts, a.Curve)
	}
	return strings.Join(parts, " ")
}

// AlgorithmOf returns the algorithm of the key attrs describe. Its Name is
// empty when attrs name none.
func AlgorithmOf(attrs *types.KeyAttributes) Algorithm {
	switch {
	case attrs == nil:
		return Algorithm{}
	case attrs.QuantumAttributes != nil:
		return Algorithm{Name: string(attrs.QuantumAttributes.Algorithm)}
	case attrs.X25519Attributes != nil:
		return Algorithm{Name: "X25519"}
	case attrs.SymmetricAlgorithm != "":
		return Algorithm{Name: string(attrs.SymmetricAlgorithm)}
	}
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		a := Algorithm{Name: x509.RSA.String()}
		if attrs.RSAAttributes != nil {
			a.KeySize = attrs.RSAAttributes.KeySize
		}
		return a
	case x509.ECDSA:
		a := Algorithm{Name: x509.ECDSA.String()}
		if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
			a.Curve = attrs.ECCAttributes.Curve.Params().Name
		}
		return a
	case x509.Ed25519:
		return Algorithm{Name: x509.Ed25519.String()}
	}
	return Algorithm{}
}

// matches reports whether a, a selector's algorithm, selects a key of
// algorithm key. A detail the key's backend does not report is not a
// mismatch: the key is shown rather than left out without a word.
func (a Algorithm) matches(key Algorithm) bool {
	name := a.Name
	if aead := types.ParseAEADAlgorithm(name); aead != "" {
		name = string(aead.ToSymmetricAlgorithm())
	}
	curve := a.Curve
	if parsed, err := types.ParseCurve(curve); err == nil && parsed != nil {
		curve = parsed.Params().Name
	}
	return (name == "" || key.Name == "" || strings.EqualFold(name, key.Name)) &&
		(a.KeySize == 0 || a.KeySize == key.KeySize || detailUnknown(key, x509.RSA, key.KeySize == 0)) &&
		(curve == "" || strings.EqualFold(curve, key.Curve) || detailUnknown(key, x509.ECDSA, key.Curve == ""))
}

// detailUnknown reports whether key, of family or of an unknown algorithm,
// has no value for a detail of family.
func detailUnknown(key Algorithm, family x509.PublicKeyAlgorithm, missing bool) bool {
	return missing && (key.Name == "" || key.Name == family.String())
}

// Selector selects keys of the caller's tenant. An empty field selects
// every key; the fields that are set must all match.
type Selector struct {
	Backend    string     `json:"backend,omitempty"`
	Algorithm  *Algorithm `json:"algorithm,omitempty"`
	NamePrefix string     `json:"name_prefix,omitempty"`

	// OlderThan selects keys whose current version is at least this old.
	OlderThan time.Duration `json:"older_than,omitempty"`
}

// Request is what a plan is made from.
type Request struct {
	Selector    Selector `json:"selector"`
	Destination string   `json:"destination"`

	// NewAlgorithm is the algorithm the keys change to; nil keeps each
	// key's own.
	NewAlgorithm *Algorithm `json:"new_algorithm,omitempty"`
}

// Validate refuses a request no plan can be made from.
func (r *Request) Validate() error {
	switch {
	case r.Destination == "":
		return ErrNoDestination
	case r.Selector.OlderThan < 0:
		return ErrInvalidAge
	case r.Selector.Backend == r.Destination && r.NewAlgorithm == nil:
		return ErrNothingToMove
	}
	return nil
}

// Key is a plan's entry for one key.
type Key struct {
	Backend string `json:"backend"`
	KeyID   string `json:"key_id"`

	// Version is the version of the key the plan was made for: its
	// current one. OlderVersions counts the ones before it, which stay in
	// the source whatever the form.
	Version       uint32 `json:"version"`
	OlderVersions int    `json:"older_versions,omitempty"`

	Algorithm Algorithm `json:"algorithm"`

	Form Form `json:"form"`

	// NewAlgorithm is the algorithm of the new version of a renewed key.
	NewAlgorithm *Algorithm `json:"new_algorithm,omitempty"`

	// Reason says why the key is renewed rather than copied, or why it
	// cannot move.
	Reason string `json:"reason,omitempty"`

	// DependentsUnknown reports that the key's public key changes and that
	// xkms does not know what relies on the old one.
	DependentsUnknown bool `json:"dependents_unknown,omitempty"`
}

// Source is what the caller read about one key.
type Source struct {
	Backend string
	Type    types.BackendType
	KeyID   string

	Version       uint32
	OlderVersions int

	// Attrs are the attributes of the current version, with the algorithm
	// its public key has.
	Attrs *types.KeyAttributes

	// Since is the earliest time the current version is known to have
	// existed, zero when none is recorded. SinceIsCreation reports that it
	// is the time the version was created, not a later one.
	Since           time.Time
	SinceIsCreation bool

	// Exports reports that the backend has an export operation.
	Exports bool

	// Blocked, CopyRefusal and RenewRefusal say why the key cannot move at
	// all, be copied or get a new version. Empty is no objection.
	Blocked      string
	CopyRefusal  string
	RenewRefusal string
}

// Destination is what the caller read about the destination backend.
type Destination struct {
	Backend    string
	Type       types.BackendType
	Imports    bool
	Algorithms types.KeyAlgorithms
}

// ageUnknown is the reason of a key an age selector cannot decide on.
const ageUnknown = "its age is not recorded, so the age selection cannot decide on it"

// SelectsName reports whether s selects keyID of backend by name alone, so a
// caller can leave out a key before it reads anything about it.
func (s *Selector) SelectsName(backend, keyID string) bool {
	return (s.Backend == "" || s.Backend == backend) && strings.HasPrefix(keyID, s.NamePrefix)
}

// Plan returns the entry of src in a plan made from req at now, and whether
// the plan has one: a key the selector does not select has none, and neither
// has a key that is already in the destination under the asked algorithm.
func Plan(req *Request, src *Source, dst *Destination, now time.Time) (Key, bool) {
	algorithm := AlgorithmOf(src.Attrs)
	if !req.Selector.SelectsName(src.Backend, src.KeyID) ||
		(req.Selector.Algorithm != nil && !req.Selector.Algorithm.matches(algorithm)) {
		return Key{}, false
	}
	target := algorithm
	if req.NewAlgorithm != nil {
		target = *req.NewAlgorithm
	}
	if src.Backend == dst.Backend && target == algorithm {
		return Key{}, false
	}

	entry := Key{
		Backend: src.Backend, KeyID: src.KeyID, Version: src.Version, OlderVersions: src.OlderVersions,
		Algorithm: algorithm, Form: FormNotMovable,
	}
	if older := req.Selector.OlderThan; older > 0 && (src.Since.IsZero() || now.Sub(src.Since) < older) {
		if src.SinceIsCreation {
			return Key{}, false
		}
		entry.Reason = ageUnknown
		return entry, true
	}
	if src.Blocked != "" {
		entry.Reason = src.Blocked
		return entry, true
	}
	notCopied := copyRefusal(src, dst, algorithm, target)
	if notCopied == "" {
		entry.Form = FormCopy
		return entry, true
	}
	if notRenewed := renewRefusal(src, dst, algorithm, target); notRenewed != "" {
		entry.Reason = "no copy: " + notCopied + "; no new version: " + notRenewed
		return entry, true
	}
	entry.Form, entry.Reason, entry.NewAlgorithm = FormRenew, notCopied, &target
	entry.DependentsUnknown = !src.Attrs.IsSymmetric()
	return entry, true
}

// copyRefusal returns why src cannot be copied to dst, or "".
func copyRefusal(src *Source, dst *Destination, algorithm, target Algorithm) string {
	switch {
	case target != algorithm:
		return fmt.Sprintf("the algorithm changes from %s to %s", algorithm, target)
	case !src.Exports || !releases(src.Type):
		return fmt.Sprintf("backend %q does not release a key to another backend", src.Backend)
	case !src.Attrs.Exportable:
		return "the key is not exportable"
	case src.CopyRefusal != "":
		return src.CopyRefusal
	case !dst.Imports || !takes(dst.Type, src.Attrs):
		return fmt.Sprintf("backend %q does not take a wrapped %s key", dst.Backend, algorithm)
	case !supports(&dst.Algorithms, algorithm):
		return fmt.Sprintf("backend %q does not support %s", dst.Backend, algorithm)
	}
	return ""
}

// renewRefusal returns why src cannot get a new version of algorithm target
// in dst, or "".
func renewRefusal(src *Source, dst *Destination, algorithm, target Algorithm) string {
	switch {
	case src.RenewRefusal != "":
		return src.RenewRefusal
	case target == algorithm && !plainKey(src.Attrs):
		return fmt.Sprintf("a key of %s has no versions", algorithm)
	case target != algorithm && !serves(src.Attrs, algorithm, target):
		return fmt.Sprintf("a key of %s does not do the work of this key of %s", target, algorithm)
	case !supports(&dst.Algorithms, target):
		return fmt.Sprintf("backend %q does not support %s", dst.Backend, target)
	}
	return ""
}

// releases reports whether a backend of type t wraps a key for the import
// parameters of another backend (ExportKeyTo). A PKCS#11 token wraps only
// under a key of its own, and a TPM and the cloud services release nothing.
func releases(t types.BackendType) bool { return t == types.BackendTypeSoftware }

// takes reports whether a backend of type t imports, under a new name, the
// key of attrs as CopyKey hands it over. The backends left out import only
// into a key made beforehand (AWS KMS, GCP KMS), under a wrapping no source
// produces (Vault, TPM 2.0) or not at all.
func takes(t types.BackendType, attrs *types.KeyAttributes) bool {
	if !plainKey(attrs) {
		return false
	}
	switch t {
	case types.BackendTypeSoftware:
		return true
	case types.BackendTypePKCS11:
		return attrs.KeyAlgorithm != x509.Ed25519
	case types.BackendTypeAzureKV:
		return attrs.KeyAlgorithm == x509.RSA || attrs.KeyAlgorithm == x509.ECDSA
	}
	return false
}

// plainKey reports whether attrs describe a key CopyKey carries and a
// rotation renews: RSA, ECDSA, Ed25519 or symmetric.
func plainKey(attrs *types.KeyAttributes) bool {
	return attrs.QuantumAttributes == nil && attrs.X25519Attributes == nil && attrs.FrostAttributes == nil
}

// serves reports whether a key of target can do the work of attrs, a key of
// algorithm: a secret key is not replaced by a key pair or the reverse, and
// only a signing key changes to another family, because the families do not
// decrypt or agree on keys alike.
func serves(attrs *types.KeyAttributes, algorithm, target Algorithm) bool {
	if attrs.FrostAttributes != nil {
		return false
	}
	secret := attrs.IsSymmetric()
	if secret || symmetric(target) {
		return secret && symmetric(target)
	}
	if target.Name == algorithm.Name {
		return true
	}
	switch attrs.KeyType {
	case types.KeyTypeEncryption, types.KeyTypeEncapsulation, types.KeyTypeSecret, types.KeyTypeHMAC, types.KeyTypeStorage:
		return false
	}
	return attrs.X25519Attributes == nil
}

// symmetric reports whether a names an AEAD algorithm.
func symmetric(a Algorithm) bool { return types.ParseAEADAlgorithm(a.Name) != "" }

// supports reports whether a backend that declares algorithms generates and
// uses keys of a.
func supports(algorithms *types.KeyAlgorithms, a Algorithm) bool {
	switch a.Name {
	case "":
		return false
	case x509.RSA.String():
		return slices.Contains(algorithms.RSAKeySizes, a.KeySize)
	case x509.ECDSA.String():
		return slices.Contains(algorithms.ECDSACurves, a.Curve)
	case x509.Ed25519.String():
		return algorithms.Ed25519
	}
	return slices.Contains(algorithms.Symmetric, types.SymmetricAlgorithm(a.Name))
}
