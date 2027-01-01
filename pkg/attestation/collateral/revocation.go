package collateral

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/snpchain"
)

// Vendor names whose revocation lists a chain needs.
type Vendor int

const (
	// VendorAMD: every certificate below AMD's ARK needs its issuer's list,
	// except a VCEK issued by its product's ASK and a VLEK issued by its
	// product's ASVK, directly below the ARK: AMD publishes only the ARK's
	// list, which covers the ASK and ASVK. A list an ASK or ASVK issued is
	// read when the cache holds one, and refused when its issuer lacks the
	// CRL Sign key usage, as those AMD publishes do.
	VendorAMD Vendor = iota + 1
	// VendorIntel: every certificate below Intel's root needs its issuer's
	// list (the root CA list, the PCK Platform or Processor CA list).
	VendorIntel
)

func (vd Vendor) String() string {
	switch vd {
	case VendorAMD:
		return "AMD"
	case VendorIntel:
		return "Intel"
	}
	return fmt.Sprintf("vendor(%d)", int(vd))
}

// CheckRevocation checks chain, a verified chain leaf first and its root
// last, against the tenant's lists at now. A list that vendor's rule
// requires and the cache lacks, that expired or is not yet valid, whose
// issuer lacks the CRL Sign key usage, whose signature does not verify under
// that issuer, or that is not a complete list (checkComplete) wraps
// ErrCollateralUnavailable; a revoked certificate wraps ErrRevoked.
func (v *View) CheckRevocation(vendor Vendor, chain []*x509.Certificate, now time.Time) error {
	if vendor != VendorAMD && vendor != VendorIntel {
		return fmt.Errorf("%w: unknown vendor %v", ErrCollateralUnavailable, vendor)
	}
	if len(chain) < 2 {
		return fmt.Errorf("%w: a chain of %d certificates has no issuer to ask", ErrCollateralUnavailable, len(chain))
	}
	return v.read(func(e *entries) error {
		return checkChain(e, vendor, chain, now)
	})
}

func checkChain(e *entries, vendor Vendor, chain []*x509.Certificate, now time.Time) error {
	rootIdx := len(chain) - 1
	for i := 0; i < rootIdx; i++ {
		cert, issuer := chain[i], chain[i+1]
		required := vendor == VendorIntel || snpchain.NeedsIssuerList(chain, i)
		crl := e.crlFor(issuer)
		if crl == nil {
			if required {
				return fmt.Errorf("%w: no %v revocation list from %q for tenant", ErrCollateralUnavailable, vendor, issuer.Subject.CommonName)
			}
			continue
		}
		if err := checkCRL(crl, cert, issuer, now); err != nil {
			return err
		}
	}
	return nil
}

// checkCRL checks cert against crl, issued by issuer, at now. The issuer must
// carry the CRL Sign key usage: one with no Key Usage extension is refused
// too, which CheckSignatureFrom alone would accept.
func checkCRL(crl *x509.RevocationList, cert, issuer *x509.Certificate, now time.Time) error {
	name := issuer.Subject.CommonName
	if issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return fmt.Errorf("%w: the revocation list from %q: its issuer lacks the CRL Sign key usage", ErrCollateralUnavailable, name)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("%w: the revocation list from %q: %w", ErrCollateralUnavailable, name, err)
	}
	if err := checkComplete(crl); err != nil {
		return fmt.Errorf("%w: the revocation list from %q: %w", ErrCollateralUnavailable, name, err)
	}
	if now.Before(crl.ThisUpdate) {
		return fmt.Errorf("%w: the revocation list from %q is valid from %s", ErrCollateralUnavailable, name, crl.ThisUpdate.UTC().Format(time.RFC3339))
	}
	if crl.NextUpdate.IsZero() || !now.Before(crl.NextUpdate) {
		return fmt.Errorf("%w: the revocation list from %q expired at %s", ErrCollateralUnavailable, name, crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return fmt.Errorf("%w: %q serial %s, by %q", ErrRevoked, cert.Subject.CommonName, cert.SerialNumber, name)
		}
	}
	return nil
}

// The extensions that mark a list as partial (RFC 5280 sections 5.2.4 and
// 5.2.5).
var (
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

// checkComplete requires crl to name every certificate its issuer revoked. A
// delta list and a list with an issuing distribution point are refused,
// marked critical or not, and so is a list with any other critical
// extension, because none is evaluated here. A critical extension on an
// entry refuses the whole list, whichever certificate the entry names (RFC
// 5280 section 5.3). checkCompleteCRL in
// pkg/attestation/vmevidence holds the same rule for the SEV-SNP appraisal,
// so a change to one belongs in both.
func checkComplete(crl *x509.RevocationList) error {
	for _, ext := range crl.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCRLIndicator):
			return errors.New("a delta list is not a complete list")
		case ext.Id.Equal(oidIssuingDistributionPoint):
			return errors.New("a list with an issuing distribution point is not a complete list")
		case ext.Critical:
			return fmt.Errorf("critical extension %s is not evaluated", ext.Id)
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical {
				return fmt.Errorf("critical extension %s of the entry for serial %s is not evaluated", ext.Id, entry.SerialNumber)
			}
		}
	}
	return nil
}
