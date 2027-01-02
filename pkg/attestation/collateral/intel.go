package collateral

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Intel's TCB statuses. A platform's level carries any of them; a level of an
// enclave identity or of a TDX module identity is UpToDate, OutOfDate or
// Revoked.
const (
	statusUpToDate                          = "UpToDate"
	statusSWHardeningNeeded                 = "SWHardeningNeeded"
	statusConfigurationNeeded               = "ConfigurationNeeded"
	statusConfigurationAndSWHardeningNeeded = "ConfigurationAndSWHardeningNeeded"
	statusOutOfDate                         = "OutOfDate"
	statusOutOfDateConfigurationNeeded      = "OutOfDateConfigurationNeeded"
	statusRevoked                           = "Revoked"
)

// The statuses, other than Revoked, that Intel defines for a platform's TCB
// level, and for a level of an enclave or TDX module identity.
var (
	platformStatuses = []string{
		statusUpToDate, statusSWHardeningNeeded, statusConfigurationNeeded,
		statusConfigurationAndSWHardeningNeeded, statusOutOfDate, statusOutOfDateConfigurationNeeded,
	}
	identityStatuses = []string{statusUpToDate, statusOutOfDate}
)

const (
	tcbInfoTDX = "TDX"
	qeIDTDQE   = "TD_QE"

	// tcbSignerCN is the subject of the certificate, issued by Intel's root
	// itself, whose key signs TCB info and enclave identities.
	tcbSignerCN = "Intel SGX TCB Signing"

	// tcbComponents is how many component SVNs a TCB level states for SGX,
	// and how many for TDX.
	tcbComponents = 16

	// moduleIDPrefix and the TDX module's major version as two hex digits
	// make the id of an entry of tdxModuleIdentities.
	moduleIDPrefix = "TDX_"

	// The first two TEE_TCB_SVN components are the TDX module's own: its
	// SVN, which each major version counts for itself, then its major
	// version.
	moduleSVNComponent   = 0
	moduleMajorComponent = 1
	moduleComponents     = 2
)

// oidSGXExtensions is the SGX extensions of an Intel PCK certificate.
var oidSGXExtensions = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}

// signedDoc is a parsed Intel document with the exact bytes its signature
// covers and its signer chain.
type signedDoc[T any] struct {
	body      T
	signed    []byte // the document's body, byte for byte
	signature []byte // r || s, 64 bytes
	issuers   []*x509.Certificate
	issueDate time.Time
	nextDate  time.Time
}

// parseSigned parses {"<field>": body, "signature": hex} and body with
// parseBody, which returns the body and its issue and next-update dates.
func parseSigned[T any](s Signed, field string, parseBody func([]byte) (T, time.Time, time.Time, error)) (*signedDoc[T], error) {
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(s.Document, &outer); err != nil {
		return nil, err
	}
	raw, ok := outer[field]
	if !ok {
		return nil, fmt.Errorf("no %q", field)
	}
	var sigHex string
	if err := json.Unmarshal(outer["signature"], &sigHex); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if len(s.IssuerChain) == 0 {
		return nil, errors.New("no signer certificate")
	}
	issuers := make([]*x509.Certificate, 0, len(s.IssuerChain))
	for i, der := range s.IssuerChain {
		cert, err := x509.ParseCertificate(bytes.Clone(der))
		if err != nil {
			return nil, fmt.Errorf("signer certificate %d: %w", i, err)
		}
		issuers = append(issuers, cert)
	}
	body, issued, next, err := parseBody(raw)
	if err != nil {
		return nil, err
	}
	return &signedDoc[T]{body: body, signed: bytes.Clone(raw), signature: sig, issuers: issuers, issueDate: issued, nextDate: next}, nil
}

// check verifies d's signer chain to root and against the tenant's lists,
// its signature, and its dates at now.
func (d *signedDoc[T]) check(e *entries, what string, root *x509.Certificate, now time.Time) error {
	if now.Before(d.issueDate) {
		return fmt.Errorf("%w: the %s is valid from %s", ErrCollateralUnavailable, what, d.issueDate.UTC().Format(time.RFC3339))
	}
	if !now.Before(d.nextDate) {
		return fmt.Errorf("%w: the %s expired at %s", ErrCollateralUnavailable, what, d.nextDate.UTC().Format(time.RFC3339))
	}
	if root == nil {
		return fmt.Errorf("%w: no root to verify the %s's signer against", ErrCollateralUnavailable, what)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inter := x509.NewCertPool()
	for _, c := range d.issuers[1:] {
		inter.AddCert(c)
	}
	chains, err := d.issuers[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("%w: the %s's signer: %w", ErrCollateralUnavailable, what, err)
	}
	// Every PCK certificate chains to the same root, so the root alone does
	// not make a key Intel's TCB signer.
	if cn := d.issuers[0].Subject.CommonName; cn != tcbSignerCN || d.issuers[0].IsCA || len(chains[0]) != 2 {
		return fmt.Errorf("%w: the %s is signed by %q, not by Intel's TCB signing certificate", ErrCollateralUnavailable, what, cn)
	}
	if err := checkChain(e, VendorIntel, chains[0], now); err != nil {
		return fmt.Errorf("the %s's signer: %w", what, err)
	}
	pub, ok := d.issuers[0].PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || len(d.signature) != 64 {
		return fmt.Errorf("%w: the %s's signature is not ECDSA P-256", ErrCollateralUnavailable, what)
	}
	digest := sha256.Sum256(d.signed)
	r := new(big.Int).SetBytes(d.signature[:32])
	s := new(big.Int).SetBytes(d.signature[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return fmt.Errorf("%w: the %s's signature does not verify", ErrCollateralUnavailable, what)
	}
	return nil
}

// svn is a component's SVN, nil when the document does not state it.
type svn struct {
	SVN *int `json:"svn"`
}

// stated checks that a level states every one of its component SVNs.
func stated(level []svn) error {
	if len(level) != tcbComponents {
		return fmt.Errorf("%d component SVNs, want %d", len(level), tcbComponents)
	}
	for i, c := range level {
		if c.SVN == nil {
			return fmt.Errorf("component %d has no SVN", i+1)
		}
	}
	return nil
}

// tcbInfo is Intel's TDX TCB info, version 3.
type tcbInfo struct {
	ID         string `json:"id"`
	IssueDate  string `json:"issueDate"`
	NextUpdate string `json:"nextUpdate"`
	FMSPC      string `json:"fmspc"`
	TCBLevels  []struct {
		TCB struct {
			SGX    []svn `json:"sgxtcbcomponents"`
			PCESVN *int  `json:"pcesvn"`
			TDX    []svn `json:"tdxtcbcomponents"`
		} `json:"tcb"`
		TCBStatus string `json:"tcbStatus"`
	} `json:"tcbLevels"`
	// TDXModule is the module of major version 0, TDXModuleIdentities the
	// modules of every other one.
	TDXModule           tdxModule           `json:"tdxModule"`
	TDXModuleIdentities []tdxModuleIdentity `json:"tdxModuleIdentities"`
}

// tdxModule is what TCB info says of a TDX module: who signed it, and its
// attributes under their mask.
type tdxModule struct {
	MRSigner       string `json:"mrsigner"`
	Attributes     string `json:"attributes"`
	AttributesMask string `json:"attributesMask"`

	mrSigner, attributes, attributesMask []byte
}

// tdxModuleIdentity is the TDX module of one major version, with the levels
// its SVN is graded against.
type tdxModuleIdentity struct {
	ID string `json:"id"`
	tdxModule
	TCBLevels []isvLevel `json:"tcbLevels"`
}

// isvLevel is a TCB level stated by one ISVSVN.
type isvLevel struct {
	TCB struct {
		ISVSVN *uint16 `json:"isvsvn"`
	} `json:"tcb"`
	TCBStatus string `json:"tcbStatus"`
}

// statedISV checks that every level states its ISVSVN and its status.
func statedISV(levels []isvLevel) error {
	for i, l := range levels {
		if l.TCB.ISVSVN == nil || l.TCBStatus == "" {
			return fmt.Errorf("TCB level %d lacks its ISVSVN or status", i)
		}
	}
	return nil
}

// hexField is a document's field that holds size bytes in hex.
type hexField struct {
	name string
	hex  string
	dst  *[]byte
	size int
}

// decodeHex decodes every field, refusing one that is absent or of another
// size.
func decodeHex(fields ...hexField) error {
	for _, f := range fields {
		b, err := hex.DecodeString(f.hex)
		if err != nil || len(b) != f.size {
			return fmt.Errorf("%s %q", f.name, f.hex)
		}
		*f.dst = b
	}
	return nil
}

func (m *tdxModule) decode() error {
	return decodeHex(
		hexField{"mrsigner", m.MRSigner, &m.mrSigner, len(TDReport{}.MRSignerSEAM)},
		hexField{"attributes", m.Attributes, &m.attributes, len(TDReport{}.SEAMAttributes)},
		hexField{"attributesMask", m.AttributesMask, &m.attributesMask, len(TDReport{}.SEAMAttributes)},
	)
}

// decodeModules decodes what the document says of the TDX module. It must
// state tdxModule and tdxModuleIdentities, and one entry at most for each
// major version.
func (ti *tcbInfo) decodeModules() error {
	if err := ti.TDXModule.decode(); err != nil {
		return fmt.Errorf("tdxModule: %w", err)
	}
	if ti.TDXModuleIdentities == nil {
		return errors.New("no tdxModuleIdentities")
	}
	seen := make(map[string]bool, len(ti.TDXModuleIdentities))
	for i := range ti.TDXModuleIdentities {
		m := &ti.TDXModuleIdentities[i]
		digits, ok := strings.CutPrefix(m.ID, moduleIDPrefix)
		if version, err := hex.DecodeString(digits); !ok || err != nil || len(version) != 1 {
			return fmt.Errorf("TDX module identity id %q", m.ID)
		}
		m.ID = strings.ToUpper(m.ID)
		if seen[m.ID] {
			return fmt.Errorf("TDX module identity %s stated twice", m.ID)
		}
		seen[m.ID] = true
		if err := m.decode(); err != nil {
			return fmt.Errorf("TDX module identity %s: %w", m.ID, err)
		}
		if m.TCBLevels == nil {
			return fmt.Errorf("TDX module identity %s has no tcbLevels", m.ID)
		}
		if err := statedISV(m.TCBLevels); err != nil {
			return fmt.Errorf("TDX module identity %s: %w", m.ID, err)
		}
	}
	return nil
}

func parseDates(issue, next string) (time.Time, time.Time, error) {
	i, err := time.Parse(time.RFC3339, issue)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("issueDate: %w", err)
	}
	n, err := time.Parse(time.RFC3339, next)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("nextUpdate: %w", err)
	}
	return i, n, nil
}

func parseTCBInfo(raw []byte) (tcbInfo, time.Time, time.Time, error) {
	var ti tcbInfo
	if err := json.Unmarshal(raw, &ti); err != nil {
		return ti, time.Time{}, time.Time{}, err
	}
	if ti.ID != tcbInfoTDX {
		return ti, time.Time{}, time.Time{}, fmt.Errorf("TCB info id %q, want %q", ti.ID, tcbInfoTDX)
	}
	fmspc, err := hex.DecodeString(ti.FMSPC)
	if err != nil || len(fmspc) != 6 {
		return ti, time.Time{}, time.Time{}, fmt.Errorf("FMSPC %q", ti.FMSPC)
	}
	ti.FMSPC = strings.ToUpper(ti.FMSPC)
	// A level that leaves an SVN out would be met by every platform.
	for i, l := range ti.TCBLevels {
		if err := stated(l.TCB.SGX); err != nil {
			return ti, time.Time{}, time.Time{}, fmt.Errorf("TCB level %d: SGX: %w", i, err)
		}
		if err := stated(l.TCB.TDX); err != nil {
			return ti, time.Time{}, time.Time{}, fmt.Errorf("TCB level %d: TDX: %w", i, err)
		}
		if l.TCB.PCESVN == nil || l.TCBStatus == "" {
			return ti, time.Time{}, time.Time{}, fmt.Errorf("TCB level %d lacks its PCESVN or status", i)
		}
	}
	if err := ti.decodeModules(); err != nil {
		return ti, time.Time{}, time.Time{}, err
	}
	issued, next, err := parseDates(ti.IssueDate, ti.NextUpdate)
	return ti, issued, next, err
}

// qeIdentity is Intel's enclave identity document for the TD QE.
type qeIdentity struct {
	ID             string     `json:"id"`
	IssueDate      string     `json:"issueDate"`
	NextUpdate     string     `json:"nextUpdate"`
	MiscSelect     string     `json:"miscselect"`
	MiscSelectMask string     `json:"miscselectMask"`
	Attributes     string     `json:"attributes"`
	AttributesMask string     `json:"attributesMask"`
	MRSigner       string     `json:"mrsigner"`
	ISVProdID      uint16     `json:"isvprodid"`
	TCBLevels      []isvLevel `json:"tcbLevels"`

	miscSelect, miscSelectMask uint32
	attributes, attributesMask []byte
	mrSigner                   []byte
}

func parseQEIdentity(raw []byte) (qeIdentity, time.Time, time.Time, error) {
	var id qeIdentity
	fail := func(err error) (qeIdentity, time.Time, time.Time, error) {
		return id, time.Time{}, time.Time{}, err
	}
	if err := json.Unmarshal(raw, &id); err != nil {
		return fail(err)
	}
	if id.ID != qeIDTDQE {
		return fail(fmt.Errorf("enclave identity id %q, want %q", id.ID, qeIDTDQE))
	}
	ms, err := strconv.ParseUint(id.MiscSelect, 16, 32)
	if err != nil {
		return fail(fmt.Errorf("miscselect: %w", err))
	}
	mask, err := strconv.ParseUint(id.MiscSelectMask, 16, 32)
	if err != nil {
		return fail(fmt.Errorf("miscselectMask: %w", err))
	}
	id.miscSelect, id.miscSelectMask = uint32(ms), uint32(mask)
	if err := decodeHex(
		hexField{"attributes", id.Attributes, &id.attributes, 16},
		hexField{"attributesMask", id.AttributesMask, &id.attributesMask, 16},
		hexField{"mrsigner", id.MRSigner, &id.mrSigner, 32},
	); err != nil {
		return fail(err)
	}
	if err := statedISV(id.TCBLevels); err != nil {
		return fail(err)
	}
	issued, next, err := parseDates(id.IssueDate, id.NextUpdate)
	return id, issued, next, err
}

// pckTCB is the TCB an Intel PCK certificate names.
type pckTCB struct {
	fmspc  string // upper-case hex
	sgx    [16]int
	pcesvn int
}

// parsePCK reads the SGX extensions of a PCK certificate.
func parsePCK(pck *x509.Certificate) (pckTCB, error) {
	type entry struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	var out pckTCB
	for _, ext := range pck.Extensions {
		if !ext.Id.Equal(oidSGXExtensions) {
			continue
		}
		var entries []entry
		if rest, err := asn1.Unmarshal(ext.Value, &entries); err != nil || len(rest) != 0 {
			return out, fmt.Errorf("SGX extensions do not parse")
		}
		haveTCB, haveFMSPC := false, false
		for _, en := range entries {
			if len(en.ID) != len(oidSGXExtensions)+1 || !en.ID[:len(oidSGXExtensions)].Equal(oidSGXExtensions) {
				continue
			}
			switch en.ID[len(oidSGXExtensions)] {
			case 2:
				var comps []entry
				if rest, err := asn1.Unmarshal(en.Value.FullBytes, &comps); err != nil || len(rest) != 0 {
					return out, fmt.Errorf("PCK TCB does not parse")
				}
				seen := 0
				for _, c := range comps {
					if len(c.ID) == 0 {
						continue
					}
					n := c.ID[len(c.ID)-1]
					if n < 1 || n > 17 {
						continue
					}
					var v int
					if rest, err := asn1.Unmarshal(c.Value.FullBytes, &v); err != nil || len(rest) != 0 {
						return out, fmt.Errorf("PCK TCB component %d does not parse", n)
					}
					if n == 17 {
						out.pcesvn = v
					} else {
						out.sgx[n-1] = v
					}
					seen++
				}
				haveTCB = seen == 17
			case 4:
				var fmspc []byte
				if rest, err := asn1.Unmarshal(en.Value.FullBytes, &fmspc); err != nil || len(rest) != 0 || len(fmspc) != 6 {
					return out, fmt.Errorf("FMSPC does not parse")
				}
				out.fmspc = strings.ToUpper(hex.EncodeToString(fmspc))
				haveFMSPC = true
			}
		}
		if !haveTCB || !haveFMSPC {
			return out, fmt.Errorf("SGX extensions lack the TCB or the FMSPC")
		}
		return out, nil
	}
	return out, fmt.Errorf("no SGX extensions")
}

// TDReport is what a quote's TD report body says of the platform that made
// it: its TCB and its TDX module.
type TDReport struct {
	TEETCBSVN      [tcbComponents]byte
	MRSignerSEAM   [48]byte
	SEAMAttributes [8]byte
}

// CheckTDXPlatform finds the tenant's TDX TCB info for the PCK
// certificate's FMSPC, checks it (signer under root, lists, signature,
// dates at now), and grades the platform in two parts.
//
// The TDX module must be the one the TCB info names for its major version,
// which is TEE_TCB_SVN component 1 (checkModule).
//
// The platform's level is the first one it meets: the PCK's SGX components
// and PCESVN, and the quote's TEE_TCB_SVN. For a module of major version 0
// all sixteen of its components are compared. Above 0 the first two are not:
// they are the module's own, graded against its identity.
//
// The status returned is the worse of the two (worseStatus). Missing or
// invalid TCB info wraps ErrCollateralUnavailable; another module, a part
// that is Revoked or meets no level, and a status Intel does not define wrap
// ErrTCBStatus. Any other status is returned for the caller to judge.
func (v *View) CheckTDXPlatform(pck *x509.Certificate, td TDReport, root *x509.Certificate, now time.Time) (string, error) {
	tcb, err := parsePCK(pck)
	if err != nil {
		return "", fmt.Errorf("%w: PCK certificate: %w", ErrTCBStatus, err)
	}
	var status string
	err = v.read(func(e *entries) error {
		var d *signedDoc[tcbInfo]
		if e != nil {
			d = e.tcbInfo[tcb.fmspc]
		}
		if d == nil {
			return fmt.Errorf("%w: no TCB info for FMSPC %s", ErrCollateralUnavailable, tcb.fmspc)
		}
		if err := d.check(e, "TCB info for FMSPC "+tcb.fmspc, root, now); err != nil {
			return err
		}
		module, err := d.body.checkModule(td)
		if err != nil {
			return err
		}
		from := 0
		if td.TEETCBSVN[moduleMajorComponent] > 0 {
			from = moduleComponents
		}
		for _, l := range d.body.TCBLevels {
			if meets(tcb.sgx[:], l.TCB.SGX) && tcb.pcesvn >= *l.TCB.PCESVN && meetsBytes(td.TEETCBSVN[from:], l.TCB.TDX[from:]) {
				if err := checkStatus("the platform's TCB level", l.TCBStatus, platformStatuses); err != nil {
					return err
				}
				status = worseStatus(l.TCBStatus, module)
				return nil
			}
		}
		return fmt.Errorf("%w: the platform meets no TCB level for FMSPC %s", ErrTCBStatus, tcb.fmspc)
	})
	return status, err
}

// checkModule checks td's TDX module against the one ti names for its major
// version, and returns the module's status. Major version 0 is tdxModule,
// whose SVN the platform's levels grade, so its status is UpToDate here. Any
// other is the entry of tdxModuleIdentities with its id, whose own levels
// grade the SVN; a version with no entry is refused.
func (ti *tcbInfo) checkModule(td TDReport) (string, error) {
	major := td.TEETCBSVN[moduleMajorComponent]
	if major == 0 {
		return statusUpToDate, ti.TDXModule.check("the TDX module", td)
	}
	id := fmt.Sprintf("%s%02X", moduleIDPrefix, major)
	what := "the TDX module " + id
	for i := range ti.TDXModuleIdentities {
		m := &ti.TDXModuleIdentities[i]
		if m.ID != id {
			continue
		}
		if err := m.check(what, td); err != nil {
			return "", err
		}
		return gradeISV(what, uint16(td.TEETCBSVN[moduleSVNComponent]), m.TCBLevels)
	}
	return "", fmt.Errorf("%w: the TCB info names no TDX module %s", ErrTCBStatus, id)
}

// check compares td's MRSIGNERSEAM, and its SEAMATTRIBUTES under the mask,
// with m's.
func (m *tdxModule) check(what string, td TDReport) error {
	if !bytes.Equal(td.MRSignerSEAM[:], m.mrSigner) {
		return fmt.Errorf("%w: MRSIGNERSEAM %x is not the signer of %s", ErrTCBStatus, td.MRSignerSEAM, what)
	}
	for i, b := range td.SEAMAttributes {
		if b&m.attributesMask[i] != m.attributes[i] {
			return fmt.Errorf("%w: SEAMATTRIBUTES %x are not those of %s", ErrTCBStatus, td.SEAMAttributes, what)
		}
	}
	return nil
}

// gradeISV returns the status of the first level svn meets. None met, a
// Revoked one and a status Intel does not define are refused.
func gradeISV(what string, svn uint16, levels []isvLevel) (string, error) {
	for _, l := range levels {
		if svn >= *l.TCB.ISVSVN {
			if err := checkStatus(fmt.Sprintf("the level of %s at SVN %d", what, svn), l.TCBStatus, identityStatuses); err != nil {
				return "", err
			}
			return l.TCBStatus, nil
		}
	}
	return "", fmt.Errorf("%w: %s at SVN %d meets no level", ErrTCBStatus, what, svn)
}

// checkStatus refuses Revoked and every status that is not in defined.
func checkStatus(what, status string, defined []string) error {
	if status == statusRevoked {
		return fmt.Errorf("%w: %s is %s", ErrTCBStatus, what, status)
	}
	if !slices.Contains(defined, status) {
		return fmt.Errorf("%w: %s has the status %q, which Intel does not define for it", ErrTCBStatus, what, status)
	}
	return nil
}

// worseStatus is the platform's status, made no better than the module's:
// an OutOfDate module makes the whole OutOfDate, and keeps the platform's
// need of configuration (OutOfDateConfigurationNeeded).
func worseStatus(platform, module string) string {
	if module != statusOutOfDate {
		return platform
	}
	switch platform {
	case statusConfigurationNeeded, statusConfigurationAndSWHardeningNeeded, statusOutOfDateConfigurationNeeded:
		return statusOutOfDateConfigurationNeeded
	default:
		return statusOutOfDate
	}
}

// meets reports whether have is at or above level in every component. The
// parsed level states them all (stated).
func meets(have []int, level []svn) bool {
	if len(level) != len(have) {
		return false
	}
	for i, l := range level {
		if have[i] < *l.SVN {
			return false
		}
	}
	return true
}

func meetsBytes(have []byte, level []svn) bool {
	ints := make([]int, len(have))
	for i, b := range have {
		ints[i] = int(b)
	}
	return meets(ints, level)
}

// QEReport is the identity of a Quoting Enclave as its report names it.
type QEReport struct {
	MiscSelect uint32
	Attributes [16]byte
	MRSigner   [32]byte
	ISVProdID  uint16
	ISVSVN     uint16
}

// CheckTDQE checks qe against the tenant's TD QE identity document (signer
// under root, lists, signature, dates at now) and returns the status of
// the first level qe's ISVSVN meets. Missing or invalid identity wraps
// ErrCollateralUnavailable; another enclave, a Revoked level, none met or a
// status Intel does not define wraps ErrTCBStatus. An OutOfDate status is
// returned for the caller to judge.
func (v *View) CheckTDQE(qe QEReport, root *x509.Certificate, now time.Time) (string, error) {
	var status string
	err := v.read(func(e *entries) error {
		var d *signedDoc[qeIdentity]
		if e != nil {
			d = e.qeIdentity[qeIDTDQE]
		}
		if d == nil {
			return fmt.Errorf("%w: no TD QE identity", ErrCollateralUnavailable)
		}
		if err := d.check(e, "TD QE identity", root, now); err != nil {
			return err
		}
		id := d.body
		if !bytes.Equal(qe.MRSigner[:], id.mrSigner) || qe.ISVProdID != id.ISVProdID {
			return fmt.Errorf("%w: the QE (MRSIGNER %x, ISVPRODID %d) is not the TD QE", ErrTCBStatus, qe.MRSigner, qe.ISVProdID)
		}
		if qe.MiscSelect&id.miscSelectMask != id.miscSelect&id.miscSelectMask {
			return fmt.Errorf("%w: QE MISCSELECT %#x", ErrTCBStatus, qe.MiscSelect)
		}
		for i := range qe.Attributes {
			if qe.Attributes[i]&id.attributesMask[i] != id.attributes[i]&id.attributesMask[i] {
				return fmt.Errorf("%w: QE ATTRIBUTES %x", ErrTCBStatus, qe.Attributes)
			}
		}
		var err error
		status, err = gradeISV("the QE", qe.ISVSVN, id.TCBLevels)
		return err
	})
	return status, err
}
