package collateral

import (
	"crypto/x509"
	"fmt"
	"time"
)

// Vendor names whose revocation lists a chain needs.
type Vendor int

const (
	// VendorAMD: AMD's ARK publishes a list that covers the ASK and ASVK,
	// and it is required. A VCEK or VLEK has no list of its own; a list an
	// ASK or ASVK issued is read when the cache holds one.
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
// last, against the tenant's lists at now. A list that the vendor
// publishes and the cache lacks, that expired or is not yet valid, or whose
// signature does not verify under its issuer wraps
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
		required := vendor == VendorIntel || i+1 == rootIdx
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

// checkCRL checks cert against crl, issued by issuer, at now.
func checkCRL(crl *x509.RevocationList, cert, issuer *x509.Certificate, now time.Time) error {
	name := issuer.Subject.CommonName
	if err := crl.CheckSignatureFrom(issuer); err != nil {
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
