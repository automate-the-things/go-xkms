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

// Package refvalue verifies signed reference values: a CoRIM (Concise
// Reference Integrity Manifest, draft-ietf-rats-corim) wrapped in a
// COSE_Sign1 message (RFC 9052). It is an RFC 9334 evidence-level primitive:
// it proves who signed a set of reference values and returns them, and it
// makes no appraisal decision. Comparing evidence against the returned values
// is the Verifier's job, which lives above this library.
//
// Only the reference-value triples of each CoMID are extracted. Endorsed
// values, attester-verification keys and device-identity keys are
// deliberately out of scope for this primitive; a CoRIM that carries them
// still verifies, and they are ignored.
//
// A uint measurement key names a PCR. A reference value whose environment
// class carries no index states final PCR values (PCRDigests); one whose class
// carries an index states the digest of one event a component image extends
// into that PCR, the index being the event's position (ComponentDigests).
// A text-string measurement key names a register a confidential guest's
// evidence states by name (Registers, RegisterDigests).
//
// Decoding, CoRIM validation and the COSE signature check are delegated to
// the Veraison reference implementation (github.com/veraison/corim and
// github.com/veraison/go-cose); this package adds the trust decision (a
// pinned key or a certificate chain from the x5chain header), the validity
// windows, and a flat, library-neutral result type.
package refvalue

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/corim/cots"
	cose "github.com/veraison/go-cose"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// VerifyOptions selects the signer trust source and the verification time.
// Exactly one of PublicKey and Roots must be set.
type VerifyOptions struct {
	// PublicKey pins the signer: the COSE signature must verify under it.
	PublicKey crypto.PublicKey

	// Roots trusts any signer whose certificate, carried in the COSE x5chain
	// header (label 33, leaf first), chains to one of these anchors.
	Roots *x509.CertPool

	// Intermediates supplements the intermediates carried in x5chain.
	Intermediates *x509.CertPool

	// Now is the verification time. The zero value means time.Now().
	Now time.Time

	// OperatorPolicy and TenantPolicy are the cryptographic agility policies
	// the signature's algorithm and key are checked against, as a signed
	// document (cryptoagility.UseSignedDocument), before the signature is
	// verified: a retired algorithm verifies until its VerifyUntil, then
	// fails with cryptoagility.ErrAlgorithmRetired, and one a policy leaves
	// out fails with cryptoagility.ErrNoAllowedAlgorithm. An invalid policy
	// is an error; a nil one limits nothing.
	OperatorPolicy *cryptoagility.Policy
	TenantPolicy   *cryptoagility.Policy
}

// Manifest is a verified CoRIM's identity and reference values.
type Manifest struct {
	// ID is the CoRIM identifier (corim-id), rendered as a string.
	ID string
	// Profile is the first profile the CoRIM declares, or "" when none.
	Profile string
	// Signer is the signer name from corim-meta.
	Signer string
	// NotBefore and NotAfter bound the signature validity from corim-meta;
	// zero when the CoRIM does not state them.
	NotBefore, NotAfter time.Time
	// ReferenceValues lists every reference-value triple of every CoMID.
	ReferenceValues []ReferenceValue
	// SoftwareTags lists every CoSWID tag of the CoRIM that has a payload (a
	// tag carrying evidence alone is not listed): an image's reference
	// values by fs-name, looked up by tag-id
	// (docs/dice-device-identity/eat-profile.md section 7). A CoSWID that is
	// no reference, one with a file inside a directory or with no files, is
	// listed with no files, so a lookup of its tag-id finds more than one
	// candidate and is refused, in this manifest or in any set of
	// references it is combined with.
	SoftwareTags []SoftwareTag
}

// ReferenceValue is one reference-value triple: an environment and the
// measurements it is expected to produce.
type ReferenceValue struct {
	Environment  Environment
	Measurements []Measurement
}

// Environment identifies the target environment of a reference value. Empty
// fields were not present in the CoRIM.
type Environment struct {
	// ClassID is the class identifier in its string form.
	ClassID string
	// ClassIDType names ClassID's type ("uuid", "oid", "psa.impl-id", ...).
	ClassIDType string
	Vendor      string
	Model       string
	// Layer and Index are nil when absent.
	Layer *uint64
	Index *uint64
	// Instance is the instance identifier in its string form.
	Instance string
	// InstanceType names Instance's type ("ueid", "uuid", "bytes", ...).
	InstanceType string
	// InstanceBytes is the instance identifier's raw bytes.
	InstanceBytes []byte
	// Group is the group identifier in its string form, GroupType names
	// its type ("uuid", "bytes"), and GroupBytes are its raw bytes: empty
	// when the environment names no group.
	Group      string
	GroupType  string
	GroupBytes []byte
}

// Measurement is one expected measurement.
type Measurement struct {
	Key     MeasurementKey
	Digests []Digest
	// SVN is the exact security version number, nil when absent or when the
	// CoRIM states a minimum rather than an exact value (MinSVN).
	SVN *uint64
	// MinSVN is the minimum security version number, nil when absent.
	MinSVN *uint64
	// RawValue is the expected raw value, nil when absent.
	RawValue []byte
	// otherValues is set when the measurement states a value the fields
	// above do not carry (a version, flags, a raw-value mask, an address,
	// a serial number, a UEID, a UUID, integrity registers or an
	// authorizing key), or one this package cannot read: a folder never
	// carries one (Folders).
	otherValues bool
}

// HasOtherValues reports whether the signed measurement states a value that
// no field of m carries, or its environment a selector that no field of
// Environment does. A caller that compares only these fields must not take
// such a measurement as met.
func (m Measurement) HasOtherValues() bool {
	return m.otherValues
}

// Measurement key kinds, as Veraison names them.
const (
	KeyKindNone                = ""
	KeyKindUint                = comid.UintType
	KeyKindOID                 = comid.OIDType
	KeyKindUUID                = comid.UUIDType
	KeyKindPSARefValID         = "psa.refval-id"
	KeyKindCCAPlatformConfigID = "cca.platform-config-id"
)

// MeasurementKey is a measurement's key (mkey). Kind is KeyKindNone when the
// measurement has no key. Uint is set only for KeyKindUint; String is the
// key's string form for every kind.
type MeasurementKey struct {
	Kind   string
	Uint   uint64
	String string
}

// Digest is one expected digest. Algorithm is an IANA Named Information Hash
// Algorithm Registry identifier (1 = sha-256, 7 = sha-384, 8 = sha-512).
type Digest struct {
	Algorithm uint64
	Value     []byte
}

// hashByAlgorithm maps the IANA named-information identifiers this package
// can select to Go hashes.
var hashByAlgorithm = map[uint64]crypto.Hash{
	swid.Sha256: crypto.SHA256,
	swid.Sha384: crypto.SHA384,
	swid.Sha512: crypto.SHA512,
}

// Hash maps the digest's algorithm to a Go hash. It reports false for any
// algorithm other than SHA-256, SHA-384 and SHA-512.
func (d Digest) Hash() (crypto.Hash, bool) {
	h, ok := hashByAlgorithm[d.Algorithm]
	return h, ok
}

// maxPCRIndex is the highest PCR index a TPM 2.0 PC Client platform defines.
const maxPCRIndex = 23

// maxComponentOrdinal bounds a component's event position; no event log
// holds more events than this (evidence.MaxEvents is far lower).
const maxComponentOrdinal = 1 << 20

// PCRDigests collects, for every measurement keyed by a uint (the PCR index
// convention of TPM CoRIM profiles), each digest computed with hash. The
// result maps a PCR index to every acceptable value for it. Measurements with
// another key kind, and components (see Component), are skipped.
func (m *Manifest) PCRDigests(hash crypto.Hash) (map[int][][]byte, error) {
	if !selectableHash(hash) {
		return nil, &errs.Detail{Err: ErrUnsupportedHash, Detail: hash.String()}
	}
	out := make(map[int][][]byte)
	for _, rv := range m.ReferenceValues {
		if rv.Environment.Index != nil {
			continue // a component's digests; see ComponentDigests
		}
		for _, meas := range rv.Measurements {
			if meas.Key.Kind != KeyKindUint {
				continue
			}
			idx, err := pcrIndex(meas.Key)
			if err != nil {
				return nil, err
			}
			for _, d := range meas.Digests {
				if h, ok := d.Hash(); !ok || h != hash {
					continue
				}
				if len(d.Value) != hash.Size() {
					return nil, &errs.Detail{Err: ErrDigestLength, Detail: "PCR " + meas.Key.String}
				}
				out[idx] = append(out[idx], bytes.Clone(d.Value))
			}
		}
	}
	return out, nil
}

// Named registers: the measurement keys a confidential guest's reference
// values use for registers that have a name and no TPM index. A signed CoRIM
// states one as a text-string mkey, which Veraison decodes as
// KeyKindCCAPlatformConfigID; Registers and RegisterDigests read such a key
// as a register name and refuse any name outside this list.
const (
	// RegisterSNPMeasurement is an SEV-SNP report's launch MEASUREMENT.
	RegisterSNPMeasurement = "snp-measurement"
	// RegisterSNPHostData is an SEV-SNP report's HOST_DATA, stated as a
	// raw value.
	RegisterSNPHostData = "snp-host-data"
	// RegisterTDXMRTD is a TDX quote's build-time measurement (MRTD).
	RegisterTDXMRTD = "tdx-mrtd"
	// RegisterTDXRTMR0 to RegisterTDXRTMR3 are a TDX quote's runtime
	// measurement registers.
	RegisterTDXRTMR0 = "tdx-rtmr0"
	RegisterTDXRTMR1 = "tdx-rtmr1"
	RegisterTDXRTMR2 = "tdx-rtmr2"
	RegisterTDXRTMR3 = "tdx-rtmr3"
)

// registerNames lists the named registers in the order Registers returns.
var registerNames = []string{
	RegisterSNPMeasurement, RegisterSNPHostData, RegisterTDXMRTD,
	RegisterTDXRTMR0, RegisterTDXRTMR1, RegisterTDXRTMR2, RegisterTDXRTMR3,
}

// Registers returns every register name this package reads.
func Registers() []string {
	return slices.Clone(registerNames)
}

// checkRegisterName refuses a name that is not one of Registers.
func checkRegisterName(name string) error {
	if !slices.Contains(registerNames, name) {
		return &errs.Detail{Err: ErrRegisterName, Detail: strconv.Quote(name)}
	}
	return nil
}

// NewRegisterMeasurement returns a CoRIM measurement keyed by the named
// register name, for a reference-value author to add digests or a raw value
// to. A name that is not one of Registers is refused with ErrRegisterName.
func NewRegisterMeasurement(name string) (*comid.Measurement, error) {
	if err := checkRegisterName(name); err != nil {
		return nil, err
	}
	m, err := comid.NewMeasurement(name, comid.CCAPlatformConfigIDType)
	if err != nil {
		return nil, &errs.Detail{Err: ErrRegisterName, Detail: err.Error()}
	}
	return m, nil
}

// Registers collects every measurement keyed by a register name, grouped by
// name, from reference values that are not components. A text-string key
// that is not one of the package's Registers is refused with
// ErrRegisterName, so a misspelt register never silently drops its
// reference value.
func (m *Manifest) Registers() (map[string][]Measurement, error) {
	out := make(map[string][]Measurement)
	for _, rv := range m.ReferenceValues {
		if rv.Environment.Index != nil {
			continue // a component's digests; see ComponentDigests
		}
		for _, meas := range rv.Measurements {
			if meas.Key.Kind != KeyKindCCAPlatformConfigID {
				continue
			}
			if err := checkRegisterName(meas.Key.String); err != nil {
				return nil, err
			}
			out[meas.Key.String] = append(out[meas.Key.String], meas)
		}
	}
	return out, nil
}

// RegisterDigests returns every acceptable value of the named register
// computed with hash. A name that is not one of Registers, or a manifest
// that names an unknown register, is refused with ErrRegisterName; a digest
// of the wrong length with ErrDigestLength.
func (m *Manifest) RegisterDigests(name string, hash crypto.Hash) ([][]byte, error) {
	if !selectableHash(hash) {
		return nil, &errs.Detail{Err: ErrUnsupportedHash, Detail: hash.String()}
	}
	if err := checkRegisterName(name); err != nil {
		return nil, err
	}
	regs, err := m.Registers()
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, meas := range regs[name] {
		for _, d := range meas.Digests {
			if h, ok := d.Hash(); !ok || h != hash {
				continue
			}
			if len(d.Value) != hash.Size() {
				return nil, &errs.Detail{Err: ErrDigestLength, Detail: "register " + name}
			}
			out = append(out, bytes.Clone(d.Value))
		}
	}
	return out, nil
}

// Component is the expected digest of one event a component image extends
// into a PCR, rather than a PCR's final value. A reference value is a
// component when its environment's class carries an index: each of its
// uint-keyed measurements names the PCR, the class index is the event's
// position among the events extended into that PCR (counting from 0, as
// evidence.Substitution counts), and the measurement's digest is the event
// digest the new image produces. Stage is the environment's class model:
// in a stage table, the name of the boot stage the event is.
type Component struct {
	PCR     int
	Ordinal int
	Digest  []byte
	Stage   string
}

// SoftwareTag is a CoSWID payload tag a CoRIM carries: the reference values
// of one image, its files by fs-name.
type SoftwareTag struct {
	// TagID is the tag-id as its CBOR encoding, a text string or a 16-byte
	// byte string, so a text and a UUID tag-id never compare equal.
	TagID []byte
	// TagVersion is the tag's tag-version.
	TagVersion int
	// Files are the payload's files, in the order the tag lists them.
	Files []SoftwareFile
}

// SoftwareFile is one payload file of a SoftwareTag.
type SoftwareFile struct {
	// FsName is the file's fs-name.
	FsName string
	// Digest is the file's hash-entry; a zero Digest when the file has none.
	Digest Digest
}

// SoftwareTagFromCoSWID decodes an untagged CoSWID into its tag-id,
// tag-version and payload files. The reference an image is appraised
// against lists its files at the payload's top level, so a payload holding a
// file under a directory is refused with ErrMalformed. A CoSWID that is not
// well formed is ErrMalformed.
func SoftwareTagFromCoSWID(body []byte) (SoftwareTag, error) {
	tag, nested, _, err := decodeSoftwareTag(body)
	if err != nil {
		return SoftwareTag{}, err
	}
	if nested {
		// A reference names only top-level files: a file under a directory
		// would be dropped silently and its digest never compared.
		return SoftwareTag{}, &errs.Joined{Lead: ErrMalformed, Cause: errNestedFiles}
	}
	return tag, nil
}

// decodeSoftwareTag decodes an untagged CoSWID into its tag-id, tag-version
// and top-level payload files, and reports whether a payload directory holds
// a file, which the returned tag does not carry, and whether it has a
// payload at all. The tag-id is read either way, so a manifest can tell one
// CoSWID's tag-id from another's.
func decodeSoftwareTag(body []byte) (tag SoftwareTag, nested, payload bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			tag, nested, payload = SoftwareTag{}, false, false
			err = &errs.Joined{Lead: ErrMalformed, Cause: fmt.Errorf("coswid decoder: %v", r)}
		}
	}()
	var s swid.SoftwareIdentity
	if err := s.FromCBOR(body); err != nil {
		return SoftwareTag{}, false, false, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	if err := checkCoSWID(&s, body); err != nil {
		return SoftwareTag{}, false, false, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	id, err := s.TagID.MarshalCBOR()
	if err != nil {
		return SoftwareTag{}, false, false, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	tag = SoftwareTag{TagID: id, TagVersion: s.TagVersion}
	payload = s.Payload != nil
	nested = payload && directoriesHoldFiles(s.Payload.Directories)
	if s.Payload == nil || s.Payload.Files == nil {
		return tag, nested, payload, nil
	}
	for _, f := range *s.Payload.Files {
		file := SoftwareFile{FsName: f.FsName}
		if f.Hash != nil {
			file.Digest = Digest{Algorithm: f.Hash.HashAlgID, Value: bytes.Clone(f.Hash.HashValue)}
		}
		tag.Files = append(tag.Files, file)
	}
	return tag, nested, payload, nil
}

// errNestedFiles is SoftwareTagFromCoSWID's refusal of a payload that holds
// a file inside a directory, which no flat file list can carry.
var errNestedFiles = errors.New("coswid: the payload holds a file inside a directory, and a reference names only top-level files")

// directoriesHoldFiles reports whether any directory, at any depth, holds a
// file.
func directoriesHoldFiles(directories *swid.Directories) bool {
	if directories == nil {
		return false
	}
	for _, directory := range *directories {
		elements := directory.PathElements
		if elements == nil {
			continue
		}
		if elements.Files != nil && len(*elements.Files) > 0 {
			return true
		}
		if directoriesHoldFiles(elements.Directories) {
			return true
		}
	}
	return false
}

// ComponentDigests returns every component measurement of the manifest with
// its digest computed with hash. A component measurement must carry exactly
// one digest of that hash; none, or more than one, is refused with
// ErrComponentDigest, because the event it replaces could not be predicted.
// A measurement keyed by anything but a register is not an event and is
// skipped; a stage table's stricter rules are the appraiser's.
func (m *Manifest) ComponentDigests(hash crypto.Hash) ([]Component, error) {
	if !selectableHash(hash) {
		return nil, &errs.Detail{Err: ErrUnsupportedHash, Detail: hash.String()}
	}
	var out []Component
	for _, rv := range m.ReferenceValues {
		if rv.Environment.Index == nil {
			continue
		}
		if *rv.Environment.Index > maxComponentOrdinal {
			return nil, &errs.Detail{Err: ErrComponentOrdinal, Detail: strconv.FormatUint(*rv.Environment.Index, 10)}
		}
		ordinal := int(*rv.Environment.Index)
		for _, meas := range rv.Measurements {
			if meas.Key.Kind != KeyKindUint {
				// A file's reference value (Files), a stage no event
				// measures, or any other key: no boot event to replace.
				continue
			}
			idx, err := pcrIndex(meas.Key)
			if err != nil {
				return nil, err
			}
			var digest []byte
			for _, d := range meas.Digests {
				if h, ok := d.Hash(); !ok || h != hash {
					continue
				}
				if digest != nil {
					return nil, &errs.Detail{Err: ErrComponentDigest, Detail: "PCR " + meas.Key.String + ": more than one " + hash.String() + " digest"}
				}
				if len(d.Value) != hash.Size() {
					return nil, &errs.Detail{Err: ErrDigestLength, Detail: "PCR " + meas.Key.String}
				}
				digest = bytes.Clone(d.Value)
			}
			if digest == nil {
				return nil, &errs.Detail{Err: ErrComponentDigest, Detail: "PCR " + meas.Key.String + ": no " + hash.String() + " digest"}
			}
			out = append(out, Component{PCR: idx, Ordinal: ordinal, Digest: digest, Stage: rv.Environment.Model})
		}
	}
	return out, nil
}

// selectableHash reports whether PCRDigests and ComponentDigests can select
// digests of hash.
func selectableHash(hash crypto.Hash) bool {
	return hash == crypto.SHA256 || hash == crypto.SHA384 || hash == crypto.SHA512
}

// pcrIndex returns a uint measurement key as a PCR index, refusing one past
// the highest PCR.
func pcrIndex(key MeasurementKey) (int, error) {
	if key.Uint > maxPCRIndex {
		return 0, &errs.Detail{Err: ErrPCRIndex, Detail: key.String}
	}
	return int(key.Uint), nil
}

// VerifySigned verifies a COSE_Sign1 signed CoRIM and returns its reference
// values. The signature must verify under the trusted signer key, the CoRIM
// must be valid, and both the corim-meta signature validity and the RIM
// validity, when present, must contain the verification time.
func VerifySigned(data []byte, opts VerifyOptions) (*Manifest, error) {
	if (opts.PublicKey == nil) == (opts.Roots == nil) {
		return nil, ErrTrustSource
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	var signed corim.SignedCorim
	if err := signed.FromCOSE(data); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}

	key := opts.PublicKey
	if opts.Roots != nil {
		leaf, err := verifySignerChain(data, opts.Roots, opts.Intermediates, now)
		if err != nil {
			return nil, err
		}
		key = leaf
	}
	if opts.OperatorPolicy != nil || opts.TenantPolicy != nil {
		alg, err := signatureAlgorithm(data)
		if err != nil {
			return nil, err
		}
		if err := permitSignature(alg, key, now, opts.OperatorPolicy, opts.TenantPolicy); err != nil {
			return nil, err
		}
	}
	if err := signed.Verify(key); err != nil {
		return nil, &errs.Joined{Lead: ErrSignature, Cause: err}
	}

	if v := signed.Meta.Validity; v != nil {
		if err := checkWindow(v.NotBefore, v.NotAfter, now, "signature validity"); err != nil {
			return nil, err
		}
	}
	if v := signed.UnsignedCorim.RimValidity; v != nil {
		if err := checkWindow(v.NotBefore, v.NotAfter, now, "rim validity"); err != nil {
			return nil, err
		}
	}

	return buildManifest(&signed)
}

// checkWindow enforces a CoRIM validity window.
func checkWindow(notBefore *time.Time, notAfter, now time.Time, what string) error {
	if notBefore != nil && now.Before(*notBefore) {
		return &errs.Detail{Err: ErrNotYetValid, Detail: what + " starts " + notBefore.UTC().Format(time.RFC3339)}
	}
	if now.After(notAfter) {
		return &errs.Detail{Err: ErrExpired, Detail: what + " ended " + notAfter.UTC().Format(time.RFC3339)}
	}
	return nil
}

// verifySignerChain extracts the x5chain header from the COSE message and
// verifies it to roots, returning the leaf's public key. The protected
// header is preferred; RFC 9360 permits either bucket, and the signature
// check that follows binds the message to the leaf key in both cases.
func verifySignerChain(data []byte, roots, extra *x509.CertPool, now time.Time) (crypto.PublicKey, error) {
	msg := cose.NewSign1Message()
	if err := msg.UnmarshalCBOR(data); err != nil {
		return nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	raw, ok := msg.Headers.Protected[cose.HeaderLabelX5Chain]
	if !ok {
		raw, ok = msg.Headers.Unprotected[cose.HeaderLabelX5Chain]
	}
	if !ok {
		return nil, &errs.Detail{Err: ErrSignerChain, Detail: "no x5chain header"}
	}
	certs, err := parseX5Chain(raw)
	if err != nil {
		return nil, err
	}

	intermediates := x509.NewCertPool()
	if extra != nil {
		intermediates = extra.Clone()
	}
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, &errs.Joined{Lead: ErrSignerChain, Cause: err}
	}
	return certs[0].PublicKey, nil
}

// parseX5Chain decodes an x5chain value: one DER certificate as a byte
// string, or an array of them, leaf first (RFC 9360 §2).
func parseX5Chain(raw any) ([]*x509.Certificate, error) {
	var ders [][]byte
	switch v := raw.(type) {
	case []byte:
		ders = [][]byte{v}
	case []any:
		for _, item := range v {
			der, ok := item.([]byte)
			if !ok {
				return nil, &errs.Detail{Err: ErrSignerChain, Detail: "x5chain element is not a byte string"}
			}
			ders = append(ders, der)
		}
	default:
		return nil, &errs.Detail{Err: ErrSignerChain, Detail: "x5chain is neither a byte string nor an array"}
	}
	if len(ders) == 0 {
		return nil, &errs.Detail{Err: ErrSignerChain, Detail: "x5chain is empty"}
	}
	certs := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrSignerChain, Cause: err}
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// buildManifest flattens a verified signed CoRIM into a Manifest.
func buildManifest(signed *corim.SignedCorim) (*Manifest, error) {
	m := &Manifest{
		ID:     signed.UnsignedCorim.GetID(),
		Signer: signed.Meta.Signer.Name,
	}
	if p := signed.UnsignedCorim.Profiles; p != nil && len(*p) > 0 {
		if s, err := (*p)[0].Get(); err == nil {
			m.Profile = s
		}
	}
	if v := signed.Meta.Validity; v != nil {
		m.NotAfter = v.NotAfter
		if v.NotBefore != nil {
			m.NotBefore = *v.NotBefore
		}
	}

	for _, tag := range signed.UnsignedCorim.Tags {
		if body, ok := bytes.CutPrefix(tag, corim.CoswidTag); ok {
			software, nested, payload, err := decodeSoftwareTag(body)
			if err != nil {
				return nil, err
			}
			// A CoSWID with no payload, one that carries only evidence,
			// states no reference values and is no candidate for a
			// reference lookup: the evidence it mirrors shares the
			// reference's tag-id by design.
			if !payload {
				continue
			}
			// A well-formed tag that measures files inside a directory
			// serves other appraisals; it is no layer reference, so it is
			// never matched on its top-level files. It is listed all the
			// same, with no files: a layer reference is found by its tag-id,
			// and another CoSWID holding that tag-id, in this CoRIM or in
			// any other the caller combines with it, makes the lookup
			// ambiguous, so the appraisal refuses the image.
			if nested {
				software.Files = nil
			}
			m.SoftwareTags = append(m.SoftwareTags, software)
			continue
		}
		body, ok := bytes.CutPrefix(tag, corim.ComidTag)
		if !ok {
			continue // a CoTS tag carries no reference values
		}
		c, paths, err := decodeCoMID(body)
		if err != nil {
			return nil, err
		}
		if c.Triples.ReferenceValues == nil {
			continue
		}
		var rvs []ReferenceValue
		for _, rv := range *c.Triples.ReferenceValues {
			rvs = append(rvs, convertReferenceValue(rv))
		}
		setPathKeys(rvs, paths)
		markUndecoded(rvs, body)
		m.ReferenceValues = append(m.ReferenceValues, rvs...)
	}
	if err := checkRegisterKeys(m); err != nil {
		return nil, err
	}
	return m, nil
}

// checkRegisterKeys refuses, at admission, a manifest whose text-string
// measurement key (the named-register form) is not one of Registers, or that
// states a named register in a component reference value, where no register
// is read: either would otherwise survive VerifySigned and storage and be
// skipped by the readers.
func checkRegisterKeys(m *Manifest) error {
	for _, rv := range m.ReferenceValues {
		for _, meas := range rv.Measurements {
			if meas.Key.Kind != KeyKindCCAPlatformConfigID {
				continue
			}
			if err := checkRegisterName(meas.Key.String); err != nil {
				return err
			}
			if rv.Environment.Index != nil {
				return &errs.Detail{Err: ErrRegisterName, Detail: strconv.Quote(meas.Key.String) + " in a component reference value"}
			}
		}
	}
	return nil
}

// decodeCoMID decodes the body of an embedded CoMID tag. The body must be one
// well-formed CBOR item with bounded container sizes first: the pinned comid
// decoder indexes past the end of a bare tag head and panics. A panic the
// decoder still raises on well-formed input is returned as ErrMalformed.
func decodeCoMID(body []byte) (c *comid.Comid, paths [][]string, err error) {
	if err := wellformedMode.Wellformed(body); err != nil {
		return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	body, paths, err = pathKeys(body)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			c, paths, err = nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: fmt.Errorf("comid decoder: %v", r)}
		}
	}()
	c = &comid.Comid{}
	if err := c.FromCBOR(body); err != nil {
		return nil, nil, &errs.Joined{Lead: ErrMalformed, Cause: err}
	}
	return c, paths, nil
}

// checkTags checks every embedded tag of an unsigned CoRIM before it is
// signed: each tag is well-formed CBOR, and each CoMID decodes and is valid.
func checkTags(tags []corim.Tag) error {
	for _, tag := range tags {
		if err := wellformedMode.Wellformed(tag); err != nil {
			return &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
		if err := checkTag(tag); err != nil {
			return err
		}
	}
	return nil
}

// checkTag decodes and validates one embedded tag by its CBOR tag number:
// a CoMID (506), CoSWID (505) or CoTS (507). Any other item, tagged or
// not, is not a CoRIM tag and is refused with ErrMalformed.
func checkTag(tag corim.Tag) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &errs.Joined{Lead: ErrMalformed, Cause: fmt.Errorf("tag decoder: %v", r)}
		}
	}()
	if body, ok := bytes.CutPrefix(tag, corim.ComidTag); ok {
		c, _, err := decodeCoMID(body)
		if err != nil {
			return err
		}
		if err := c.Valid(); err != nil {
			return &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
		return nil
	}
	if body, ok := bytes.CutPrefix(tag, corim.CoswidTag); ok {
		var s swid.SoftwareIdentity
		if err := s.FromCBOR(body); err != nil {
			return &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
		if err := checkCoSWID(&s, body); err != nil {
			return &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
		return nil
	}
	if body, ok := bytes.CutPrefix(tag, cots.CotsTag); ok {
		var c cots.ConciseTaStore
		if err := c.FromCBOR(body); err != nil {
			return &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
		if err := c.Valid(); err != nil {
			return &errs.Joined{Lead: ErrMalformed, Cause: err}
		}
		return nil
	}
	return &errs.Joined{Lead: ErrMalformed, Cause: errors.New("tag is not a CoMID, CoSWID or CoTS")}
}

// checkCoSWID enforces the fields RFC 9393 requires of a concise-swid-tag
// that the decoder fills with zero values when they are absent: a tag-id
// (a decoded zero TagID marshals as CBOR null), a tag-version (read from
// body, the raw tag, since 0 is legal), a software-name, and at
// least one entity, each named with a valid role, one of them the
// tag-creator.
func checkCoSWID(s *swid.SoftwareIdentity, body []byte) error {
	id, err := s.TagID.MarshalCBOR()
	if err != nil || bytes.Equal(id, []byte{0xf6}) || s.TagID.String() == "" {
		return errors.New("coswid: tag-id is required")
	}
	if s.SoftwareName == "" {
		return errors.New("coswid: software-name is required")
	}
	if len(s.Entities) == 0 {
		return errors.New("coswid: entity is required")
	}
	for i, e := range s.Entities {
		if e.EntityName == "" {
			return fmt.Errorf("coswid: entity %d: entity-name is required", i)
		}
		if err := e.Roles.Check(); err != nil {
			return fmt.Errorf("coswid: entity %d: %w", i, err)
		}
	}
	var tag map[any]cbor.RawMessage
	if err := cbor.Unmarshal(body, &tag); err != nil {
		return fmt.Errorf("coswid: %w", err)
	}
	// The decoder fills a missing tag-version with 0, a legal value, so
	// presence is read from the wire.
	if _, ok := tag[uint64(coswidKeyTagVersion)]; !ok {
		return ErrCoSWIDTagVersion
	}
	tagCreator, err := coswidHasTagCreator(tag)
	if err != nil {
		return fmt.Errorf("coswid: %w", err)
	}
	if !tagCreator {
		return errors.New("coswid: an entity with the tag-creator role is required")
	}
	return nil
}

// CoSWID map keys (RFC 9393) read from the raw tag.
const (
	coswidKeyEntity     = 2
	coswidKeyTagVersion = 12
	coswidKeyRole       = 33
)

// coswidHasTagCreator reports whether an entity of the raw concise-swid-tag
// map holds the registered tag-creator role, code point 1
// (swid.RoleTagCreator). It reads the wire form because the swid decoder
// turns the text "tagCreator" into code point 1 and swid.Roles.String joins
// code points and free text alike: only the unsigned integer 1 counts, a
// text role never does, whatever it spells.
func coswidHasTagCreator(tag map[any]cbor.RawMessage) (bool, error) {
	entities, err := cborOneOrMany(tag[uint64(coswidKeyEntity)])
	if err != nil {
		return false, fmt.Errorf("entity: %w", err)
	}
	for i, raw := range entities {
		var entity map[any]cbor.RawMessage
		if err := cbor.Unmarshal(raw, &entity); err != nil {
			return false, fmt.Errorf("entity %d: %w", i, err)
		}
		roles, err := cborOneOrMany(entity[uint64(coswidKeyRole)])
		if err != nil {
			return false, fmt.Errorf("entity %d: role: %w", i, err)
		}
		for _, r := range roles {
			var v any
			if err := cbor.Unmarshal(r, &v); err != nil {
				return false, fmt.Errorf("entity %d: role: %w", i, err)
			}
			if n, ok := v.(uint64); ok && n == uint64(swid.RoleTagCreator) {
				return true, nil
			}
		}
	}
	return false, nil
}

// cborOneOrMany splits a CoSWID "one-or-more" value: a CBOR array yields
// its items, any other item is the only value, and an absent key none.
func cborOneOrMany(raw cbor.RawMessage) ([]cbor.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[0]>>5 != 4 { // not CBOR major type 4 (array)
		return []cbor.RawMessage{raw}, nil
	}
	var items []cbor.RawMessage
	if err := cbor.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	return items, nil
}

// convertReferenceValue maps one Veraison reference-value triple.
func convertReferenceValue(rv comid.ReferenceValue) ReferenceValue {
	out := ReferenceValue{Environment: convertEnvironment(rv.Environment)}
	for _, meas := range rv.Measurements {
		out.Measurements = append(out.Measurements, convertMeasurement(meas))
	}
	return out
}

// convertEnvironment maps a Veraison environment.
func convertEnvironment(env comid.Environment) Environment {
	var out Environment
	if c := env.Class; c != nil {
		if c.ClassID != nil && c.ClassID.IsSet() {
			out.ClassID = c.ClassID.String()
			out.ClassIDType = c.ClassID.Type()
		}
		if c.Vendor != nil {
			out.Vendor = *c.Vendor
		}
		if c.Model != nil {
			out.Model = *c.Model
		}
		out.Layer = cloneUint(c.Layer)
		out.Index = cloneUint(c.Index)
	}
	if inst := env.Instance; inst != nil && inst.Value != nil {
		out.Instance = inst.String()
		out.InstanceType = inst.Type()
		out.InstanceBytes = bytes.Clone(inst.Bytes())
	}
	if g := env.Group; g != nil && g.Value != nil {
		out.Group = g.String()
		out.GroupType = g.Type()
		out.GroupBytes = bytes.Clone(g.Bytes())
	}
	return out
}

// convertMeasurement maps a Veraison measurement.
func convertMeasurement(meas comid.Measurement) Measurement {
	var out Measurement
	if k := meas.Key; k != nil && k.IsSet() {
		out.Key = MeasurementKey{Kind: k.Type(), String: k.Value.String()}
		if u, err := k.GetKeyUint(); err == nil {
			out.Key.Uint = u
		}
	}
	if d := meas.Val.Digests; d != nil {
		for _, h := range *d {
			out.Digests = append(out.Digests, Digest{Algorithm: h.HashAlgID, Value: bytes.Clone(h.HashValue)})
		}
	}
	if s := meas.Val.SVN; s != nil && s.Value != nil {
		switch v := s.Value.(type) {
		case comid.TaggedSVN:
			n := uint64(v)
			out.SVN = &n
		case *comid.TaggedSVN:
			n := uint64(*v)
			out.SVN = &n
		case comid.TaggedMinSVN:
			n := uint64(v)
			out.MinSVN = &n
		case *comid.TaggedMinSVN:
			n := uint64(*v)
			out.MinSVN = &n
		default:
			out.otherValues = true
		}
	}
	if r := meas.Val.RawValue; r != nil {
		b, err := r.GetBytes()
		if err != nil {
			out.otherValues = true
		}
		out.RawValue = bytes.Clone(b)
	}
	v := meas.Val
	out.otherValues = out.otherValues || v.Ver != nil || v.Flags != nil || v.RawValueMask != nil || v.MACAddr != nil ||
		v.IPAddr != nil || v.SerialNumber != nil || v.UEID != nil || v.UUID != nil ||
		v.IntegrityRegisters != nil || meas.AuthorizedBy != nil
	return out
}

// Map keys the CoMID decoder reads (draft-ietf-rats-corim). It drops any
// other without an error.
var (
	environmentKeys = []int64{0, 1, 2}
	classKeys       = []int64{0, 1, 2, 3, 4}
	measurementKeys = []int64{measurementKeyMkey, measurementKeyMval, 2}
	mvalKeys        = []int64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 14}
)

const (
	environmentKeyClass = 0
	measurementKeyMval  = 1
)

// markUndecoded sets otherValues on each measurement of rvs, the reference
// values decoded from the CoMID body, whose signed form holds a map key the
// decoder does not read, in itself or in its triple's environment. Where the
// signed form cannot be followed the measurement is marked too.
func markUndecoded(rvs []ReferenceValue, body []byte) {
	// known decodes raw as a map and reports whether keys hold all of its.
	known := func(raw cbor.RawMessage, keys []int64) (map[int64]cbor.RawMessage, bool) {
		var m map[int64]cbor.RawMessage
		if pathKeyMode.Unmarshal(raw, &m) != nil {
			return nil, false
		}
		for k := range m {
			if !slices.Contains(keys, k) {
				return m, false
			}
		}
		return m, true
	}
	var top, triples map[int64]cbor.RawMessage
	var rts [][]cbor.RawMessage
	followed := pathKeyMode.Unmarshal(body, &top) == nil &&
		pathKeyMode.Unmarshal(top[comidKeyTriples], &triples) == nil &&
		pathKeyMode.Unmarshal(triples[triplesKeyReferenceVals], &rts) == nil &&
		len(rts) == len(rvs)
	for i := range rvs {
		var measurements []cbor.RawMessage
		envKnown := false
		if followed && len(rts[i]) == 2 && pathKeyMode.Unmarshal(rts[i][1], &measurements) == nil {
			var env map[int64]cbor.RawMessage
			if env, envKnown = known(rts[i][0], environmentKeys); envKnown && env[environmentKeyClass] != nil {
				_, envKnown = known(env[environmentKeyClass], classKeys)
			}
		}
		for j := range rvs[i].Measurements {
			ok := envKnown && len(measurements) == len(rvs[i].Measurements)
			if ok {
				var meas map[int64]cbor.RawMessage
				if meas, ok = known(measurements[j], measurementKeys); ok {
					_, ok = known(meas[measurementKeyMval], mvalKeys)
				}
			}
			if !ok {
				rvs[i].Measurements[j].otherValues = true
			}
		}
	}
}

// cloneUint copies an optional uint so the result does not alias the
// decoded CoRIM.
func cloneUint(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
