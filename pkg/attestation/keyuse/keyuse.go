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

// Package keyuse decides from a device's own evidence whether an enrolled
// key can be used only with its PIN.
//
// What signs a statement also has to make it: a statement whose content the
// host supplies and the device only signs is refused. A signer counts only
// if its chain reaches a root filed under
// truststore.PurposeAuthenticatorMaker. The roots are read on every call, so
// a removed root vouches for nothing from then on, and with no root filed no
// evidence verifies.
package keyuse

import (
	"context"
	"crypto"
	"crypto/x509"
	"fmt"
	"reflect"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// The evidence formats.
const (
	// FormatPIV is the attestation a PIV card signs over the key of a slot.
	FormatPIV = "piv"

	// FormatWebAuthn is the registration of a passkey.
	FormatWebAuthn = "webauthn"
)

// Evidence is what a device says of one of its keys, in the device's own
// form.
type Evidence struct {
	// Format is FormatPIV or FormatWebAuthn.
	Format string

	// Statement is the slot's attestation certificate in DER for FormatPIV,
	// and the RegistrationResponseJSON document of the WebAuthn standard for
	// FormatWebAuthn.
	Statement []byte

	// Chain holds DER certificates between the statement's signer and its
	// maker's root. For FormatPIV it starts with the card's own certificate.
	// A registration carries its signer's certificate itself, so for
	// FormatWebAuthn Chain is empty or adds intermediates. A root in it
	// vouches for nothing.
	Chain [][]byte
}

// EnrolledKey names the key the evidence has to be about.
type EnrolledKey struct {
	// PublicKey is the enrolled key, for FormatPIV.
	PublicKey crypto.PublicKey

	// CredentialID and RelyingParty name the enrolled passkey, for
	// FormatWebAuthn.
	CredentialID []byte
	RelyingParty string
}

// Result is what verified evidence says.
type Result struct {
	// Format is the evidence's format.
	Format string

	// NeedsPIN is true when the evidence says that the key is used only with
	// its PIN. Evidence can verify and leave it false: a key whose PIN
	// policy is "never", missing or unreadable, or a registration made
	// without user verification.
	NeedsPIN bool

	// RootFingerprint is the truststore.Fingerprint of the maker's root the
	// signer's chain reached.
	RootFingerprint string

	// VerifiedAt is when the evidence was verified.
	VerifiedAt time.Time
}

// Verifier verifies evidence against the authenticator-maker roots of a
// trust-root store. It keeps no roots between calls.
type Verifier struct {
	roots truststore.PurposeLister
}

// NewVerifier returns a Verifier that reads its roots from roots. A nil
// store, also a nil pointer to one, is refused with ErrNoTrustRoots.
func NewVerifier(roots truststore.PurposeLister) (*Verifier, error) {
	if isNilStore(roots) {
		return nil, ErrNoTrustRoots
	}
	return &Verifier{roots: roots}, nil
}

// isNilStore reports whether roots is nil or holds a nil pointer.
func isNilStore(roots truststore.PurposeLister) bool {
	if roots == nil {
		return true
	}
	value := reflect.ValueOf(roots)
	return value.Kind() == reflect.Pointer && value.IsNil()
}

// Verify verifies ev for the key enrolled. A nil error means that a trusted
// maker's device made the evidence and that it is about that key; whether
// the key needs its PIN is Result.NeedsPIN. The roots are read under ctx when
// the store can do so, as truststore.DAOStore can; when ctx ends before they
// are read, Verify returns the context's error.
func (v *Verifier) Verify(ctx context.Context, ev Evidence, enrolled EnrolledKey) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch ev.Format {
	case FormatPIV:
		return v.verifyPIV(ctx, ev, enrolled)
	case FormatWebAuthn:
		return v.verifyWebAuthn(ctx, ev, enrolled)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownFormat, ev.Format)
	}
}

// anchorStore is a store that reads the roots of a purpose under the
// caller's context, which truststore.PurposeLister does not take.
type anchorStore interface {
	Anchors(ctx context.Context, purpose truststore.CertPurpose) ([]*x509.Certificate, error)
}

var _ anchorStore = (*truststore.DAOStore)(nil)

// makerRoots reads the authenticator-maker roots from the store. A store
// without a read under a context is not stopped by ctx, but what it returns
// after ctx is done is dropped. A done context's error is returned as it is.
func (v *Verifier) makerRoots(ctx context.Context) ([]*x509.Certificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	var err error
	if store, ok := v.roots.(anchorStore); ok {
		certs, err = store.Anchors(ctx, truststore.PurposeAuthenticatorMaker)
	} else {
		certs, err = v.roots.CertificatesByPurpose(truststore.PurposeAuthenticatorMaker)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read the roots: %w", ErrUntrustedMaker, err)
	}
	return certs, nil
}

// parseChain parses the certificates of a chain.
func parseChain(chain [][]byte) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(chain))
	for i, der := range chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: chain certificate %d: %w", ErrStatement, i, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// result verifies signer through intermediates to an authenticator-maker
// root read from the store now, and returns a Result that names the root. A
// store error refuses, and so does a context that ends before the roots are
// read.
func (v *Verifier) result(ctx context.Context, format string, signer *x509.Certificate, intermediates []*x509.Certificate, needsPIN bool) (*Result, error) {
	certs, err := v.makerRoots(ctx)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	for _, cert := range certs {
		if cert != nil {
			roots.AddCert(cert)
		}
	}
	pool := x509.NewCertPool()
	for _, cert := range intermediates {
		pool.AddCert(cert)
	}
	now := time.Now()
	paths, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: pool,
		CurrentTime:   now,
		// Attestation certificates carry no extended key usage, and an empty
		// list here would ask for server authentication.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUntrustedMaker, err)
	}
	path := paths[0]
	return &Result{
		Format:          format,
		NeedsPIN:        needsPIN,
		RootFingerprint: truststore.Fingerprint(path[len(path)-1]),
		VerifiedAt:      now,
	}, nil
}
