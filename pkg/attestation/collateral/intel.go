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
	"strconv"
	"strings"
	"time"
)

// Intel's TCB statuses this package names.
const (
	statusRevoked = "Revoked"
	tcbInfoTDX    = "TDX"
	qeIDTDQE      = "TD_QE"

	// tcbSignerCN is the subject of the certificate, issued by Intel's root
	// itself, whose key signs TCB info and enclave identities.
	tcbSignerCN = "Intel SGX TCB Signing"

	// tcbComponents is how many component SVNs a TCB level states for SGX,
	// and how many for TDX.
	tcbComponents = 16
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
	issued, next, err := parseDates(ti.IssueDate, ti.NextUpdate)
	return ti, issued, next, err
}

// qeIdentity is Intel's enclave identity document for the TD QE.
type qeIdentity struct {
	ID             string `json:"id"`
	IssueDate      string `json:"issueDate"`
	NextUpdate     string `json:"nextUpdate"`
	MiscSelect     string `json:"miscselect"`
	MiscSelectMask string `json:"miscselectMask"`
	Attributes     string `json:"attributes"`
	AttributesMask string `json:"attributesMask"`
	MRSigner       string `json:"mrsigner"`
	ISVProdID      uint16 `json:"isvprodid"`
	TCBLevels      []struct {
		TCB struct {
			ISVSVN *uint16 `json:"isvsvn"`
		} `json:"tcb"`
		TCBStatus string `json:"tcbStatus"`
	} `json:"tcbLevels"`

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
	for _, f := range []struct {
		name string
		hex  string
		dst  *[]byte
		size int
	}{
		{"attributes", id.Attributes, &id.attributes, 16},
		{"attributesMask", id.AttributesMask, &id.attributesMask, 16},
		{"mrsigner", id.MRSigner, &id.mrSigner, 32},
	} {
		b, err := hex.DecodeString(f.hex)
		if err != nil || len(b) != f.size {
			return fail(fmt.Errorf("%s %q", f.name, f.hex))
		}
		*f.dst = b
	}
	for i, l := range id.TCBLevels {
		if l.TCB.ISVSVN == nil || l.TCBStatus == "" {
			return fail(fmt.Errorf("TCB level %d lacks its ISVSVN or status", i))
		}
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

// CheckTDXPlatform finds the tenant's TDX TCB info for the PCK
// certificate's FMSPC, checks it (signer under root, lists, signature,
// dates at now), and returns the status of the first TCB level the
// platform meets: the PCK's SGX components and PCESVN and teeTCBSVN, the
// quote's TEE_TCB_SVN. Missing or invalid TCB info wraps
// ErrCollateralUnavailable; a Revoked level or none met wraps ErrTCBStatus.
func (v *View) CheckTDXPlatform(pck *x509.Certificate, teeTCBSVN [16]byte, root *x509.Certificate, now time.Time) (string, error) {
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
		for _, l := range d.body.TCBLevels {
			if meets(tcb.sgx[:], l.TCB.SGX) && tcb.pcesvn >= *l.TCB.PCESVN && meetsBytes(teeTCBSVN[:], l.TCB.TDX) {
				status = l.TCBStatus
				if status == statusRevoked {
					return fmt.Errorf("%w: the platform's TCB level is %s", ErrTCBStatus, status)
				}
				return nil
			}
		}
		return fmt.Errorf("%w: the platform meets no TCB level for FMSPC %s", ErrTCBStatus, tcb.fmspc)
	})
	return status, err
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
// ErrCollateralUnavailable; another enclave, a Revoked level or none met
// wraps ErrTCBStatus.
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
		for _, l := range id.TCBLevels {
			if qe.ISVSVN >= *l.TCB.ISVSVN {
				status = l.TCBStatus
				if status == statusRevoked {
					return fmt.Errorf("%w: the QE's ISVSVN %d level is %s", ErrTCBStatus, qe.ISVSVN, status)
				}
				return nil
			}
		}
		return fmt.Errorf("%w: the QE's ISVSVN %d meets no level", ErrTCBStatus, qe.ISVSVN)
	})
	return status, err
}
