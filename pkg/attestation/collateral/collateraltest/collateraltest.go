// Package collateraltest builds synthetic vendor collateral for tests:
// revocation lists, Intel PCK certificate extensions, and signed Intel TCB
// info and QE identity documents in the layout Intel's PCS serves.
package collateraltest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// OIDSGXExtensions is the OID of the SGX extensions in an Intel PCK
// certificate.
var OIDSGXExtensions = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}

// CRL returns a DER revocation list issued by issuer, signed with key,
// valid from thisUpdate to nextUpdate, that revokes the serials.
func CRL(t testing.TB, issuer *x509.Certificate, key crypto.Signer, thisUpdate, nextUpdate time.Time, revoked ...*big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(thisUpdate.Unix()),
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
	}
	for _, serial := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: thisUpdate,
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, key)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}
	return der
}

// PCKTCB is the TCB an Intel PCK certificate names.
type PCKTCB struct {
	FMSPC  [6]byte
	SGX    [16]byte // SGX TCB component SVNs
	PCESVN int
}

// PCKExtension returns the SGX extensions of a PCK certificate that names
// tcb.
func PCKExtension(t testing.TB, tcb PCKTCB) pkix.Extension {
	t.Helper()
	type entry struct {
		ID    asn1.ObjectIdentifier
		Value any
	}
	sub := func(arc ...int) asn1.ObjectIdentifier {
		return append(append(asn1.ObjectIdentifier{}, OIDSGXExtensions...), arc...)
	}
	tcbEntries := make([]entry, 0, 18)
	for i, svn := range tcb.SGX {
		tcbEntries = append(tcbEntries, entry{ID: sub(2, i+1), Value: int(svn)})
	}
	tcbEntries = append(tcbEntries,
		entry{ID: sub(2, 17), Value: tcb.PCESVN},
		entry{ID: sub(2, 18), Value: tcb.SGX[:]},
	)
	tcbDER, err := asn1.Marshal(tcbEntries)
	if err != nil {
		t.Fatalf("marshal PCK TCB: %v", err)
	}
	value, err := asn1.Marshal([]entry{
		{ID: sub(1), Value: make([]byte, 16)},
		{ID: sub(2), Value: asn1.RawValue{FullBytes: tcbDER}},
		{ID: sub(3), Value: []byte{0, 0}},
		{ID: sub(4), Value: tcb.FMSPC[:]},
	})
	if err != nil {
		t.Fatalf("marshal SGX extensions: %v", err)
	}
	return pkix.Extension{Id: OIDSGXExtensions, Value: value}
}

// TCBLevel is one level of an Intel TDX TCB info document.
type TCBLevel struct {
	SGX    [16]byte
	PCESVN int
	TDX    [16]byte
	Status string
}

// TDXModule is a TCB info document's tdxModule: the signer and attributes of
// a TDX module.
type TDXModule struct {
	MRSigner                   [48]byte
	Attributes, AttributesMask [8]byte
}

// TDXModuleIdentity is an entry of a TCB info document's
// tdxModuleIdentities, the module of one major version.
type TDXModuleIdentity struct {
	ID string // "TDX_" and the major version as two hex digits
	TDXModule
	Levels []QELevel
}

// TDXModules is what a TCB info document says of the TDX module.
type TDXModules struct {
	Module     TDXModule // major version 0
	Identities []TDXModuleIdentity
}

// IntelModules names the modules as Intel's documents do: an MRSIGNER and
// attributes of zero under a full mask, for major version 0 and for majors,
// each up to date from SVN 0 on.
func IntelModules(majors ...byte) TDXModules {
	intel := TDXModule{AttributesMask: [8]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}}
	out := TDXModules{Module: intel}
	for _, major := range majors {
		out.Identities = append(out.Identities, TDXModuleIdentity{
			ID:        fmt.Sprintf("TDX_%02X", major),
			TDXModule: intel,
			Levels:    []QELevel{{ISVSVN: 0, Status: "UpToDate"}},
		})
	}
	return out
}

// TCBInfo returns a TDX TCB info document for fmspc, signed with key, that
// names Intel's modules of major versions 0 and 1 (IntelModules).
func TCBInfo(t testing.TB, key *ecdsa.PrivateKey, fmspc [6]byte, issue, next time.Time, levels ...TCBLevel) []byte {
	t.Helper()
	return TCBInfoWithModules(t, key, fmspc, issue, next, IntelModules(1), levels...)
}

// TCBInfoWithModules is TCBInfo with the TDX modules it names.
func TCBInfoWithModules(t testing.TB, key *ecdsa.PrivateKey, fmspc [6]byte, issue, next time.Time, modules TDXModules, levels ...TCBLevel) []byte {
	t.Helper()
	type module struct {
		MRSigner       string `json:"mrsigner"`
		Attributes     string `json:"attributes"`
		AttributesMask string `json:"attributesMask"`
	}
	type identity struct {
		ID string `json:"id"`
		module
		TCBLevels []isvLevel `json:"tcbLevels"`
	}
	moduleOf := func(m TDXModule) module {
		return module{upperHex(m.MRSigner[:]), upperHex(m.Attributes[:]), upperHex(m.AttributesMask[:])}
	}
	identities := make([]identity, len(modules.Identities))
	for i, m := range modules.Identities {
		identities[i] = identity{ID: m.ID, module: moduleOf(m.TDXModule), TCBLevels: isvLevels(issue, m.Levels)}
	}
	type svn struct {
		SVN int `json:"svn"`
	}
	comps := func(b [16]byte) []svn {
		out := make([]svn, len(b))
		for i, v := range b {
			out[i] = svn{SVN: int(v)}
		}
		return out
	}
	type level struct {
		TCB struct {
			SGX    []svn `json:"sgxtcbcomponents"`
			PCESVN int   `json:"pcesvn"`
			TDX    []svn `json:"tdxtcbcomponents"`
		} `json:"tcb"`
		TCBDate   string `json:"tcbDate"`
		TCBStatus string `json:"tcbStatus"`
	}
	ls := make([]level, len(levels))
	for i, l := range levels {
		ls[i].TCB.SGX = comps(l.SGX)
		ls[i].TCB.PCESVN = l.PCESVN
		ls[i].TCB.TDX = comps(l.TDX)
		ls[i].TCBDate = issue.UTC().Format(time.RFC3339)
		ls[i].TCBStatus = l.Status
	}
	body, err := json.Marshal(map[string]any{
		"id":                      "TDX",
		"version":                 3,
		"issueDate":               issue.UTC().Format(time.RFC3339),
		"nextUpdate":              next.UTC().Format(time.RFC3339),
		"fmspc":                   upperHex(fmspc[:]),
		"pceId":                   "0000",
		"tcbType":                 0,
		"tcbEvaluationDataNumber": 17,
		"tdxModule":               moduleOf(modules.Module),
		"tdxModuleIdentities":     identities,
		"tcbLevels":               ls,
	})
	if err != nil {
		t.Fatalf("marshal TCB info: %v", err)
	}
	return signed(t, key, "tcbInfo", body)
}

// QELevel is one level of a QE identity document, or of a TDX module
// identity.
type QELevel struct {
	ISVSVN int
	Status string
}

// isvLevel is a QELevel as a document states it.
type isvLevel struct {
	TCB struct {
		ISVSVN int `json:"isvsvn"`
	} `json:"tcb"`
	TCBDate   string `json:"tcbDate"`
	TCBStatus string `json:"tcbStatus"`
}

func isvLevels(issue time.Time, levels []QELevel) []isvLevel {
	out := make([]isvLevel, len(levels))
	for i, l := range levels {
		out[i].TCB.ISVSVN = l.ISVSVN
		out[i].TCBDate = issue.UTC().Format(time.RFC3339)
		out[i].TCBStatus = l.Status
	}
	return out
}

func upperHex(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }

// QEIdentity is the content of an Intel TD QE identity document.
type QEIdentity struct {
	MiscSelect, MiscSelectMask uint32
	Attributes, AttributesMask [16]byte
	MRSigner                   [32]byte
	ISVProdID                  int
	Levels                     []QELevel
}

// QEIdentityDocument returns a TD_QE identity document, signed with key.
func QEIdentityDocument(t testing.TB, key *ecdsa.PrivateKey, issue, next time.Time, id QEIdentity) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"id":                      "TD_QE",
		"version":                 2,
		"issueDate":               issue.UTC().Format(time.RFC3339),
		"nextUpdate":              next.UTC().Format(time.RFC3339),
		"tcbEvaluationDataNumber": 17,
		"miscselect":              fmt.Sprintf("%08X", id.MiscSelect),
		"miscselectMask":          fmt.Sprintf("%08X", id.MiscSelectMask),
		"attributes":              upperHex(id.Attributes[:]),
		"attributesMask":          upperHex(id.AttributesMask[:]),
		"mrsigner":                upperHex(id.MRSigner[:]),
		"isvprodid":               id.ISVProdID,
		"tcbLevels":               isvLevels(issue, id.Levels),
	})
	if err != nil {
		t.Fatalf("marshal QE identity: %v", err)
	}
	return signed(t, key, "enclaveIdentity", body)
}

// signed wraps body as {"<field>": body, "signature": hex(r||s)}, the
// signature an ECDSA P-256 signature over body's exact bytes.
func signed(t testing.TB, key *ecdsa.PrivateKey, field string, body []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(body)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign %s: %v", field, err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return []byte(fmt.Sprintf(`{%q:%s,"signature":%q}`, field, body, hex.EncodeToString(sig)))
}
