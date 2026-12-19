package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// EntryKindCertIssued is the kind of the transparency log entry a CA writes
// for every certificate it issues (SPEC row transparency-log).
const EntryKindCertIssued = "cert-issued"

var (
	// ErrIssuanceLogRequired refuses an issuance on a CA that has no
	// transparency log to write its entry to and was not explicitly
	// configured to issue unlogged (Params.UnloggedIssuance).
	ErrIssuanceLogRequired = errors.New("ca: issuance refused: no transparency log is configured and unlogged issuance is not enabled")

	// ErrIssuanceLogFailed refuses an issuance whose transparency log
	// entry could not be written. The certificate is neither stored nor
	// returned.
	ErrIssuanceLogFailed = errors.New("ca: issuance refused: the transparency log entry could not be written")

	// ErrIssuanceLogConflict refuses construction of a CA given both an
	// IssuanceLog and UnloggedIssuance.
	ErrIssuanceLogConflict = errors.New("ca: IssuanceLog and UnloggedIssuance are mutually exclusive")
)

// IssuedEntry is the cert-issued transparency log entry for one
// certificate.
type IssuedEntry struct {
	// Kind is EntryKindCertIssued.
	Kind string

	// CertificateSHA256 is the SHA-256 digest of the certificate's DER.
	CertificateSHA256 [sha256.Size]byte

	// Serial is the certificate's serial number.
	Serial *big.Int

	// Profile is the name of the issuance profile, empty when the
	// issuance named none.
	Profile string

	// TenantID is the issuing tenant, empty for a tenantless issuance.
	TenantID string
}

// IssuanceLog appends the cert-issued entry of every certificate a CA
// issues to the transparency log. An error refuses the issuance.
type IssuanceLog interface {
	AppendIssued(ctx context.Context, entry *IssuedEntry) error
}

// validateIssuanceLog refuses the contradictory pair of a log and the
// unlogged opt-out.
func validateIssuanceLog(log IssuanceLog, unlogged bool) error {
	if log != nil && unlogged {
		return ErrIssuanceLogConflict
	}
	return nil
}

// checkIssuanceLog refuses, before anything is signed, an issuance on a CA
// with no log that has not opted out.
func (ca *CA) checkIssuanceLog() error {
	if ca.issuanceLog == nil && !ca.unloggedIssuance {
		return ErrIssuanceLogRequired
	}
	return nil
}

// logIssued writes the cert-issued entry of cert. A CA that opted out of
// logging writes nothing.
func (ca *CA) logIssued(ctx context.Context, cert *x509.Certificate, profile ProfileProvider, tenantID string) error {
	if ca.issuanceLog == nil {
		return ca.checkIssuanceLog()
	}
	entry := &IssuedEntry{
		Kind:              EntryKindCertIssued,
		CertificateSHA256: sha256.Sum256(cert.Raw),
		Serial:            new(big.Int).Set(cert.SerialNumber),
		TenantID:          tenantID,
	}
	if profile != nil {
		entry.Profile = profile.Name()
	}
	if err := ca.issuanceLog.AppendIssued(ctx, entry); err != nil {
		return &errs.Joined{Lead: ErrIssuanceLogFailed, Cause: err}
	}
	return nil
}

// unloggedIssuanceWarning is the start-up warning that names the
// unlogged-issuance opt-out.
const unloggedIssuanceWarning = "ca: certificates are issued without a transparency log entry until the verifiable log is connected"

// unloggedIssuanceWarnOnce limits the unlogged-issuance warning to one per
// process, however many CAs are built with the opt-out.
var unloggedIssuanceWarnOnce = new(sync.Once)

// warnUnloggedIssuance logs the unlogged-issuance start-up warning once per
// process.
func warnUnloggedIssuance() {
	unloggedIssuanceWarnOnce.Do(func() {
		slog.Warn(unloggedIssuanceWarning, "spec_row", "transparency-log", "issue", 2661)
	})
}
