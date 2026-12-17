// Package collateraltest builds synthetic vendor collateral for tests:
// revocation lists, Intel PCK certificate extensions, and signed Intel TCB
// info and QE identity documents in the layout Intel's PCS serves. It is
// internal: only the attestation packages' tests use it.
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

// TCBInfo returns a TDX TCB info document for fmspc, signed with key.
func TCBInfo(t testing.TB, key *ecdsa.PrivateKey, fmspc [6]byte, issue, next time.Time, levels ...TCBLevel) []byte {
	t.Helper()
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
		"fmspc":                   strings.ToUpper(hex.EncodeToString(fmspc[:])),
		"pceId":                   "0000",
		"tcbType":                 0,
		"tcbEvaluationDataNumber": 17,
		"tcbLevels":               ls,
	})
	if err != nil {
		t.Fatalf("marshal TCB info: %v", err)
	}
	return signed(t, key, "tcbInfo", body)
}

// QELevel is one level of a QE identity document.
type QELevel struct {
	ISVSVN int
	Status string
}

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
	type level struct {
		TCB struct {
			ISVSVN int `json:"isvsvn"`
		} `json:"tcb"`
		TCBDate   string `json:"tcbDate"`
		TCBStatus string `json:"tcbStatus"`
	}
	ls := make([]level, len(id.Levels))
	for i, l := range id.Levels {
		ls[i].TCB.ISVSVN = l.ISVSVN
		ls[i].TCBDate = issue.UTC().Format(time.RFC3339)
		ls[i].TCBStatus = l.Status
	}
	up := func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
	body, err := json.Marshal(map[string]any{
		"id":                      "TD_QE",
		"version":                 2,
		"issueDate":               issue.UTC().Format(time.RFC3339),
		"nextUpdate":              next.UTC().Format(time.RFC3339),
		"tcbEvaluationDataNumber": 17,
		"miscselect":              fmt.Sprintf("%08X", id.MiscSelect),
		"miscselectMask":          fmt.Sprintf("%08X", id.MiscSelectMask),
		"attributes":              up(id.Attributes[:]),
		"attributesMask":          up(id.AttributesMask[:]),
		"mrsigner":                up(id.MRSigner[:]),
		"isvprodid":               id.ISVProdID,
		"tcbLevels":               ls,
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
