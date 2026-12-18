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

package truststore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// RootListPayloadType is the DSSE payload type of a signed trust-root list
// (docs/SPEC.md trust-root-list-sync).
const RootListPayloadType = "application/vnd.xkms.trust-root-list+json"

// maxRootListRoots bounds the roots one list may carry.
const maxRootListRoots = 1024

var (
	// ErrRootListUnsigned is returned for a root list that carries no
	// signature.
	ErrRootListUnsigned = errors.New("truststore: trust-root list is not signed")

	// ErrRootListAuthority is returned for a root list that the configured
	// authority of its purpose did not sign: a signature by another key, or
	// a list for a purpose the authority does not issue.
	ErrRootListAuthority = errors.New("truststore: trust-root list is not signed by the configured authority")

	// ErrRootListStale is returned for a root list whose sequence is not
	// above the one the store holds for its purpose.
	ErrRootListStale = errors.New("truststore: trust-root list is not newer than the list held")

	// ErrRootListInvalid is returned for a root list that does not parse:
	// a malformed envelope or payload, a wrong payload type, a zero
	// sequence or a root that is not a CA certificate.
	ErrRootListInvalid = errors.New("truststore: invalid trust-root list")

	// ErrRootListManaged is returned for a removal or reclassification of
	// a root a held signed list carries, or of a root of a purpose a list
	// replaced: only a newer signed list changes those roots.
	ErrRootListManaged = errors.New("truststore: trust root is managed by a signed trust-root list")
)

// RootListAuthority is the configured issuer of one purpose's root lists:
// only a list its certificate's key signed replaces that purpose's roots.
type RootListAuthority struct {
	// Purpose is the purpose whose roots the authority's lists replace.
	Purpose CertPurpose
	// Certificate carries the authority's public key.
	Certificate *x509.Certificate
}

// RootList is the payload of a signed trust-root list.
type RootList struct {
	// Purpose is the purpose whose roots the list replaces.
	Purpose CertPurpose `json:"purpose"`
	// Sequence is the list's position: each list an authority issues for a
	// purpose carries a higher sequence than the last. It starts at 1.
	Sequence uint64 `json:"sequence"`
	// IssuedAt is when the authority issued the list.
	IssuedAt time.Time `json:"issued_at"`
	// Roots are the DER certificates of the purpose's roots.
	Roots [][]byte `json:"roots"`
}

// RootListEnvelope is a DSSE envelope over a RootList.
type RootListEnvelope struct {
	PayloadType string                  `json:"payloadType"`
	Payload     []byte                  `json:"payload"`
	Signatures  []RootListSignatureItem `json:"signatures"`
}

// RootListSignatureItem is one DSSE signature. KeyID is the SHA-256
// fingerprint of the signer's certificate.
type RootListSignatureItem struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

// RootListPosition records which list a purpose's roots came from.
type RootListPosition struct {
	// Purpose is the purpose the list replaced the roots of.
	Purpose CertPurpose `json:"purpose"`
	// Authority is the SHA-256 fingerprint of the authority certificate.
	Authority string `json:"authority"`
	// Sequence is the list's position.
	Sequence uint64 `json:"sequence"`
	// Digest is the hex SHA-256 of the signed payload.
	Digest string `json:"digest"`
	// IssuedAt is when the authority issued the list.
	IssuedAt time.Time `json:"issued_at"`
}

// RootListPositioner is a trust-root store that reports the positions of
// the root lists it holds; an appraiser that reads the store reports them.
type RootListPositioner interface {
	RootListPositions() ([]RootListPosition, error)
}

// PlatformRootSnapshot is the platform trust-root store as one
// attestation-key appraisal judges by: the quarantined roots, the withdrawn
// fingerprints and the positions of the lists held, all taken as of one
// state of the list records, so the positions name exactly the lists whose
// withdrawals the snapshot carries. The withdrawals are those that bind
// PurposeTPMManufacturer: a list of another purpose neither adds nor
// cancels one.
type PlatformRootSnapshot struct {
	// Quarantined are the fingerprints of the roots held as PurposeSynced,
	// a record's or the quarantine list's, whether or not the current
	// PurposeTPMManufacturer list carries them: a list grant never lifts
	// a quarantine.
	Quarantined []string
	// Removed are the fingerprints of the roots the PurposeTPMManufacturer
	// list withdrew, and of the roots removed one by one or dropped by the
	// quarantine list that the current PurposeTPMManufacturer list does
	// not grant.
	Removed []string
	// Positions are the positions of the held quarantine list and
	// attestation-key root list, the lists the withdrawals are judged by,
	// sorted by purpose.
	Positions []RootListPosition
}

// RootListPAE is the DSSE pre-authentication encoding an authority signs:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body.
func RootListPAE(payload []byte) []byte {
	out := "DSSEv1 " + strconv.Itoa(len(RootListPayloadType)) + " " + RootListPayloadType + " " + strconv.Itoa(len(payload)) + " "
	return append([]byte(out), payload...)
}

// verifiedRootList is a list whose signature the authority's key verified.
type verifiedRootList struct {
	list     RootList
	roots    []*x509.Certificate
	position RootListPosition
}

// verifyRootList parses a signed list and checks it against authority. It
// refuses an unsigned list (ErrRootListUnsigned), a list the authority did
// not sign or that names another purpose (ErrRootListAuthority) and a list
// that does not parse (ErrRootListInvalid). It never consults the store.
func verifyRootList(authority RootListAuthority, signed []byte) (*verifiedRootList, error) {
	if authority.Certificate == nil {
		return nil, &DetailError{Err: ErrRootListAuthority, Detail: ": no authority certificate is configured"}
	}
	if !IsAnchorPurpose(authority.Purpose) {
		return nil, &DetailError{Err: ErrNotAnchorPurpose, Detail: fmt.Sprintf(": root list authority purpose %q", authority.Purpose)}
	}
	var env RootListEnvelope
	if err := json.Unmarshal(signed, &env); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrRootListInvalid, Cause: fmt.Errorf("decode envelope: %w", err)}
	}
	if env.PayloadType != RootListPayloadType {
		return nil, &DetailError{Err: ErrRootListInvalid, Detail: fmt.Sprintf(": payload type %q", env.PayloadType)}
	}
	if len(env.Signatures) == 0 {
		return nil, ErrRootListUnsigned
	}
	authorityID := Fingerprint(authority.Certificate)
	pae := RootListPAE(env.Payload)
	verified := false
	for _, sig := range env.Signatures {
		if sig.KeyID != authorityID || len(sig.Sig) == 0 {
			continue
		}
		if verifyAuthoritySignature(authority.Certificate, pae, sig.Sig) == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, &DetailError{Err: ErrRootListAuthority, Detail: ": authority " + authorityID}
	}

	var list RootList
	if err := json.Unmarshal(env.Payload, &list); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrRootListInvalid, Cause: fmt.Errorf("decode payload: %w", err)}
	}
	if list.Purpose != authority.Purpose {
		return nil, &DetailError{Err: ErrRootListAuthority, Detail: fmt.Sprintf(": list purpose %q, authority purpose %q", list.Purpose, authority.Purpose)}
	}
	if list.Sequence == 0 {
		return nil, &DetailError{Err: ErrRootListInvalid, Detail: ": sequence 0"}
	}
	if len(list.Roots) > maxRootListRoots {
		return nil, &DetailError{Err: ErrRootListInvalid, Detail: fmt.Sprintf(": %d roots exceed %d", len(list.Roots), maxRootListRoots)}
	}
	roots := make([]*x509.Certificate, 0, len(list.Roots))
	seen := make(map[string]struct{}, len(list.Roots))
	for i, der := range list.Roots {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrRootListInvalid, Cause: fmt.Errorf("root %d: %w", i, err)}
		}
		if !cert.IsCA {
			return nil, &DetailError{Err: ErrRootListInvalid, Detail: fmt.Sprintf(": root %d is not a CA certificate", i)}
		}
		fp := Fingerprint(cert)
		if _, dup := seen[fp]; dup {
			continue
		}
		seen[fp] = struct{}{}
		roots = append(roots, cert)
	}
	digest := sha256.Sum256(env.Payload)
	return &verifiedRootList{
		list:  list,
		roots: roots,
		position: RootListPosition{
			Purpose:   list.Purpose,
			Authority: authorityID,
			Sequence:  list.Sequence,
			Digest:    hex.EncodeToString(digest[:]),
			IssuedAt:  list.IssuedAt.UTC(),
		},
	}, nil
}

// verifyAuthoritySignature checks sig over msg with the authority
// certificate's key: ECDSA (SHA-256 on P-256, SHA-384 on P-384, SHA-512 on
// P-521), Ed25519 or RSA-PSS over SHA-256. Any other key is refused.
func verifyAuthoritySignature(cert *x509.Certificate, msg, sig []byte) error {
	var algo x509.SignatureAlgorithm
	switch key := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256():
			algo = x509.ECDSAWithSHA256
		case elliptic.P384():
			algo = x509.ECDSAWithSHA384
		case elliptic.P521():
			algo = x509.ECDSAWithSHA512
		default:
			return fmt.Errorf("truststore: unsupported authority curve %s", key.Curve.Params().Name)
		}
	case ed25519.PublicKey:
		algo = x509.PureEd25519
	case *rsa.PublicKey:
		algo = x509.SHA256WithRSAPSS
	default:
		return fmt.Errorf("truststore: unsupported authority key %T", cert.PublicKey)
	}
	if err := cert.CheckSignature(algo, msg, sig); err != nil {
		return fmt.Errorf("truststore: verify root list signature: %w", err)
	}
	return nil
}
