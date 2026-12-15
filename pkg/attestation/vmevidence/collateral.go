package vmevidence

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// ReferenceStore is the part of a tenant's collateral cache that holds its
// signed reference values and the signers it currently accepts them from.
type ReferenceStore interface {
	// ReferenceValues returns the signed CoRIM (COSE_Sign1) the tenant
	// stores under name: nil when none is stored.
	ReferenceValues(ctx context.Context, name string) ([]byte, error)
	// ReferenceSigners returns the tenant's current reference-signer
	// endorsements: CA certificates that anchor a signer's x5chain, and
	// pinned public keys. A withdrawn signer is in neither.
	ReferenceSigners(ctx context.Context) (roots []*x509.Certificate, keys []crypto.PublicKey, err error)
}

// bindReportData returns SHA-512 over domain, then challenge, protocol and
// the recipient key's PKIX DER, each preceded by its length as a big-endian
// uint32. A binding with a challenge under minChallengeLen bytes, no
// protocol or no recipient key is refused with ErrUnbound.
func bindReportData(domain string, challenge []byte, protocol string, recipient crypto.PublicKey) ([reportDataSize]byte, error) {
	var out [reportDataSize]byte
	if len(challenge) < minChallengeLen {
		return out, fmt.Errorf("%w: challenge of %d bytes, want at least %d", ErrUnbound, len(challenge), minChallengeLen)
	}
	if protocol == "" {
		return out, fmt.Errorf("%w: no protocol", ErrUnbound)
	}
	if recipient == nil {
		return out, fmt.Errorf("%w: no recipient key", ErrUnbound)
	}
	spki, err := x509.MarshalPKIXPublicKey(recipient)
	if err != nil {
		return out, fmt.Errorf("%w: recipient key: %w", ErrUnbound, err)
	}
	h := sha512.New()
	for _, field := range [][]byte{[]byte(domain), challenge, []byte(protocol), spki} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(field)))
		h.Write(n[:])
		h.Write(field)
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

// verifiedReferenceValues reads the signed CoRIM store holds under name and
// verifies it now against the tenant's current reference signers: the CA
// certificates as x5chain anchors, then each pinned key. Missing or
// unreadable reference values are ErrReference; a CoRIM no current signer
// signed is ErrReferenceSigner.
func (v *Verifier) verifiedReferenceValues(ctx context.Context, store ReferenceStore, name string) (*refvalue.Manifest, error) {
	signed, err := store.ReferenceValues(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("%w: read reference values %q: %w", ErrReference, name, err)
	}
	if len(signed) == 0 {
		return nil, fmt.Errorf("%w: no reference values %q are stored", ErrReference, name)
	}
	roots, keys, err := store.ReferenceSigners(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: read reference signers: %w", ErrReferenceSigner, err)
	}
	if len(roots) == 0 && len(keys) == 0 {
		return nil, fmt.Errorf("%w: the tenant has no reference signer", ErrReferenceSigner)
	}
	now := v.now()
	var failures []error
	if len(roots) > 0 {
		pool := x509.NewCertPool()
		for _, r := range roots {
			pool.AddCert(r)
		}
		manifest, err := refvalue.VerifySigned(signed, refvalue.VerifyOptions{Roots: pool, Now: now})
		if err == nil {
			return manifest, nil
		}
		failures = append(failures, err)
	}
	for _, key := range keys {
		manifest, err := refvalue.VerifySigned(signed, refvalue.VerifyOptions{PublicKey: key, Now: now})
		if err == nil {
			return manifest, nil
		}
		failures = append(failures, err)
	}
	return nil, fmt.Errorf("%w: reference values %q: %w", ErrReferenceSigner, name, errors.Join(failures...))
}

// registerDigests returns the digests of hash and size, in m, of register
// reg in reference values whose environment is vendor and model.
func registerDigests(m *refvalue.Manifest, vendor, model string, reg uint64, hash crypto.Hash, size int) [][]byte {
	var out [][]byte
	for _, rv := range m.ReferenceValues {
		if rv.Environment.Vendor != vendor || rv.Environment.Model != model {
			continue
		}
		for _, meas := range rv.Measurements {
			if meas.Key.Kind != refvalue.KeyKindUint || meas.Key.Uint != reg {
				continue
			}
			for _, d := range meas.Digests {
				if h, ok := d.Hash(); ok && h == hash && len(d.Value) == size {
					out = append(out, d.Value)
				}
			}
		}
	}
	return out
}

// checkCRL refuses unless der is a CRL that issuer issued and signed, that
// is current at now, and that lists none of certs that issuer issued. what
// names the CRL in errors. Missing, unreadable, stale or unauthenticated
// CRLs are ErrCollateral; a listed certificate is ErrRevoked.
func checkCRL(der []byte, what string, issuer *x509.Certificate, certs []*x509.Certificate, now time.Time) error {
	if len(der) == 0 {
		return fmt.Errorf("%w: no %s CRL is cached", ErrCollateral, what)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return fmt.Errorf("%w: %s CRL: %w", ErrCollateral, what, err)
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return fmt.Errorf("%w: %s CRL issued by %q, not the chain's %q", ErrCollateral, what, crl.Issuer, issuer.Subject)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("%w: %s CRL signature: %w", ErrCollateral, what, err)
	}
	if now.Before(crl.ThisUpdate) {
		return fmt.Errorf("%w: %s CRL not valid before %s", ErrCollateral, what, crl.ThisUpdate.UTC().Format(time.RFC3339))
	}
	if crl.NextUpdate.IsZero() || !now.Before(crl.NextUpdate) {
		return fmt.Errorf("%w: %s CRL stale since %s", ErrCollateral, what, crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	for _, cert := range certs {
		if !bytes.Equal(cert.RawIssuer, crl.RawIssuer) {
			continue
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return fmt.Errorf("%w: %q serial %s is on the %s CRL", ErrRevoked, cert.Subject.CommonName, cert.SerialNumber, what)
			}
		}
	}
	return nil
}
