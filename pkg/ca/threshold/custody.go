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

package threshold

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
	"unicode"

	pkica "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var (
	// ErrInvalidCustodyRule is returned for a custody rule that names no
	// holders, repeats a holder, names an empty or unprintable holder, or
	// sets a threshold below 2 or above the number of holders.
	ErrInvalidCustodyRule = errors.New("threshold: invalid custody rule")

	// ErrQuorum is returned when a ceremony gets fewer distinct current
	// holders' shares than it needs.
	ErrQuorum = errors.New("threshold: quorum not met")

	// ErrShareRefused is returned for a share that is not one of the
	// authority's current shares: another key, a removed holder, an earlier
	// epoch, a wiped share or a second share of the same holder.
	ErrShareRefused = errors.New("threshold: share refused")

	// ErrCeremonyLog is returned when a ceremony's record cannot be appended
	// to the ceremony log; the ceremony's output is discarded.
	ErrCeremonyLog = errors.New("threshold: ceremony not logged")

	// ErrNoX509Algorithm is returned by IssueCertificate for a suite whose
	// signatures have no X.509 signature algorithm.
	ErrNoX509Algorithm = errors.New("threshold: suite has no X.509 signature algorithm")

	// ErrUnsupportedSuite is returned for a suite go-frost does not provide.
	ErrUnsupportedSuite = errors.New("threshold: unsupported suite")

	// ErrHolderKey is returned for a whole-key custody rule whose holder keys
	// are missing, extra, of an unsupported type or size, or shared by two
	// holders, and for a CA key x509 cannot sign with.
	ErrHolderKey = errors.New("threshold: invalid holder key")

	// ErrApprovalRefused is returned for an approval that is not a current
	// holder's valid signature over the proposal: a removed or unknown
	// holder, a bad or stale signature, or a second approval of one holder.
	ErrApprovalRefused = errors.New("threshold: approval refused")

	// ErrSubjectKey is returned for a self-signed issuance (no issuer
	// certificate) whose subject key is not the CA key: the certificate
	// would name the CA as issuer and fail verification under its own key.
	ErrSubjectKey = errors.New("threshold: subject key is not the CA key")

	// ErrOldQuorumRetained is returned for a resharing ceremony that would
	// leave enough previous-epoch shares unretired to still form a quorum
	// for the same group key: those shares sign under the CA key with no
	// authority involved. Present more shares, so they are retired, or
	// rotate the CA key (a new Authority from a fresh keygen) when they
	// cannot be.
	ErrOldQuorumRetained = errors.New("threshold: reshare leaves an old quorum")
)

// CustodyRule is the deployment's custody rule for a threshold CA key: the
// named share holders and the number of them a ceremony needs.
type CustodyRule struct {
	// Threshold is the number of distinct holders whose shares sign.
	Threshold uint32
	// Holders names every share holder, one share each.
	Holders []string
}

// Validate refuses a rule with no holders, a repeated, empty or
// unprintable holder name, or a threshold below 2 or above len(Holders).
func (r CustodyRule) Validate() error {
	if len(r.Holders) < 2 {
		return fmt.Errorf("%w: %d holders, need at least 2", ErrInvalidCustodyRule, len(r.Holders))
	}
	if r.Threshold < 2 || int(r.Threshold) > len(r.Holders) {
		return fmt.Errorf("%w: threshold %d of %d holders", ErrInvalidCustodyRule, r.Threshold, len(r.Holders))
	}
	seen := make(map[string]struct{}, len(r.Holders))
	for _, h := range r.Holders {
		if h == "" {
			return fmt.Errorf("%w: empty holder name", ErrInvalidCustodyRule)
		}
		for _, c := range h {
			if !unicode.IsPrint(c) {
				return fmt.Errorf("%w: holder name %q has an unprintable character", ErrInvalidCustodyRule, h)
			}
		}
		if _, dup := seen[h]; dup {
			return fmt.Errorf("%w: holder %q named twice", ErrInvalidCustodyRule, h)
		}
		seen[h] = struct{}{}
	}
	return nil
}

// CeremonyKind names a ceremony in the ceremony log.
type CeremonyKind string

// The ceremonies an Authority records.
const (
	CeremonyKeygen  CeremonyKind = "keygen"
	CeremonySign    CeremonyKind = "sign"
	CeremonyIssue   CeremonyKind = "issue"
	CeremonyRefresh CeremonyKind = "refresh"
	CeremonyReshare CeremonyKind = "reshare"
)

// Record is one ceremony as the ceremony log records it.
type Record struct {
	Kind  CeremonyKind
	KeyID string
	// Suite is the FROST suite of a threshold key; empty for a whole-key
	// authority.
	Suite types.FrostAlgorithm
	// Algorithm is the public-key algorithm of a whole-key authority's CA
	// key; empty for a threshold key.
	Algorithm string
	// Epoch is the share epoch after the ceremony.
	Epoch uint64
	// Threshold and Holders are the custody rule after the ceremony.
	Threshold uint32
	Holders   []string
	// Participants are the holders whose shares took part.
	Participants []string
	// Removed are the holders a reshare removed.
	Removed []string
	// Digest is the SHA-256 of the signed message or the issued
	// certificate; empty for key ceremonies.
	Digest []byte
	// Serial is the issued certificate's serial number, decimal.
	Serial string
	// Profile and Tenant label an issued certificate in its cert-issued
	// log entry (WithProfile, WithTenant).
	Profile string
	Tenant  string
	Time    time.Time
}

// IssueOption labels the certificate an issuance ceremony makes. A label is
// recorded with the certificate and changes nothing in it.
type IssueOption func(*issueLabels)

type issueLabels struct{ profile, tenant string }

// WithProfile names the profile the certificate is issued under. Without
// it a CA certificate is recorded under pkica.ProfileNameCA and any other
// certificate with no profile.
func WithProfile(name string) IssueOption {
	return func(l *issueLabels) { l.profile = name }
}

// WithTenant names the tenant the certificate is issued to.
func WithTenant(id string) IssueOption {
	return func(l *issueLabels) { l.tenant = id }
}

// labelsFor resolves the labels opts give the certificate template makes.
func labelsFor(template *x509.Certificate, opts []IssueOption) issueLabels {
	var l issueLabels
	for _, opt := range opts {
		if opt != nil {
			opt(&l)
		}
	}
	if l.profile == "" && template.BasicConstraintsValid && template.IsCA {
		l.profile = pkica.ProfileNameCA
	}
	return l
}

// CeremonyLog is the transparency log ceremonies are recorded in. Append
// returns an error when the record is not durably logged.
type CeremonyLog interface {
	Append(ctx context.Context, rec Record) error
}
