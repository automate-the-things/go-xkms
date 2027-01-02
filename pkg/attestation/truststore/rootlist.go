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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/trustrootlist"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

	// errNoAuthoritySignature is the cause of ErrRootListAuthority for a
	// list with no signature whose keyid is the authority's.
	errNoAuthoritySignature = errors.New("truststore: no signature names the authority")

	// errRootListManaged is returned for a removal or reclassification of
	// a root a held signed list carries, or of a root of a purpose a list
	// replaced: only a newer signed list changes those roots.
	// The transports classify it as a failed precondition.
	errRootListManaged = trustrootlist.ErrManaged
)

// RootListAuthority is the configured issuer of one purpose's root lists:
// only a list its certificate's key signed replaces that purpose's roots.
type RootListAuthority struct {
	// Purpose is the purpose whose roots the authority's lists replace.
	Purpose CertPurpose
	// Certificate carries the authority's public key.
	Certificate *x509.Certificate
	// Operator and Tenant are the crypto policies a list's signature must
	// satisfy; a nil one limits nothing.
	Operator, Tenant *cryptoagility.Policy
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
	// SignatureAlgorithm names the algorithm the list is signed with
	// (dsse.Verify). It is empty in a list that names none.
	SignatureAlgorithm cryptoagility.Name `json:"signatureAlgorithm,omitempty"`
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
	env, err := dsse.Parse(signed, RootListPayloadType)
	if errors.Is(err, dsse.ErrUnsigned) {
		return nil, ErrRootListUnsigned
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrRootListInvalid, Cause: err}
	}
	authorityID := Fingerprint(authority.Certificate)
	if err := verifyAuthoritySignature(authority, env); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrRootListAuthority, Cause: fmt.Errorf("authority %s: %w", authorityID, err)}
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

// verifyAuthoritySignature checks that one of env's signatures whose keyid is
// the fingerprint of cert verifies under its key, with the algorithm the list
// names. A list that names none, as lists made before the member did, is
// verified with the key's own algorithm (unnamedListAlgorithms).
func verifyAuthoritySignature(authority RootListAuthority, env *dsse.Envelope) error {
	cert := authority.Certificate
	unnamed, err := unnamedListAlgorithms(cert.PublicKey)
	if err != nil {
		return err
	}
	id := Fingerprint(cert)
	byAuthority := *env
	byAuthority.Signatures = nil
	for _, sig := range env.Signatures {
		if sig.KeyID == id && len(sig.Sig) != 0 {
			byAuthority.Signatures = append(byAuthority.Signatures, sig)
		}
	}
	if len(byAuthority.Signatures) == 0 {
		return errNoAuthoritySignature
	}
	_, err = dsse.Verify(&byAuthority, cert.PublicKey, dsse.VerifyOptions{
		Use:      cryptoagility.UseSignedDocument,
		Operator: authority.Operator,
		Tenant:   authority.Tenant,
		Unnamed:  unnamed,
	})
	return err
}

// unnamedListAlgorithms returns the algorithm of a list that names none:
// ECDSA with SHA-256 on P-256, SHA-384 on P-384 and SHA-512 on P-521,
// Ed25519, or RSA-PSS over SHA-256. An ML-DSA key has none: its lists always
// name their algorithm. Any other key is no authority's.
func unnamedListAlgorithms(publicKey crypto.PublicKey) ([]cryptoagility.Name, error) {
	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256():
			return []cryptoagility.Name{cryptoagility.Name(types.SigECDSAWithSHA256)}, nil
		case elliptic.P384():
			return []cryptoagility.Name{cryptoagility.Name(types.SigECDSAWithSHA384)}, nil
		case elliptic.P521():
			return []cryptoagility.Name{cryptoagility.Name(types.SigECDSAWithSHA512)}, nil
		}
		return nil, fmt.Errorf("truststore: unsupported authority curve %s", key.Curve.Params().Name)
	case ed25519.PublicKey:
		return []cryptoagility.Name{cryptoagility.Name(types.SigEd25519)}, nil
	case *rsa.PublicKey:
		return []cryptoagility.Name{cryptoagility.Name(types.SigSHA256WithRSAPSS)}, nil
	case *mldsa.PublicKey:
		return nil, nil
	}
	return nil, fmt.Errorf("truststore: unsupported authority key %T", publicKey)
}
