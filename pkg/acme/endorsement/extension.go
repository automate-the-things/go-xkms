package endorsement

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// OIDEndorser identifies the non-critical certificate extension that names
// the admin who endorsed the device. Its value is DER:
// Endorser ::= SEQUENCE { tenant UTF8String, principal UTF8String }
var OIDEndorser = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 101, 26}

// endorserASN1 is the wire form of the endorser extension value.
type endorserASN1 struct {
	Tenant    string `asn1:"utf8"`
	Principal string `asn1:"utf8"`
	// Basis is ENUMERATED { endorsed(0), tofu(1) } DEFAULT endorsed: an
	// endorsed approval omits it, so it encodes as the extension did before
	// the basis existed.
	Basis asn1.Enumerated `asn1:"optional,default:0"`
}

// Extension returns the non-critical certificate extension recording the
// approval's endorsing admin and tenant.
func (a Approval) Extension() (pkix.Extension, error) {
	if a.Principal == "" || a.Tenant == "" {
		return pkix.Extension{}, fmt.Errorf("%w: empty principal or tenant", ErrMalformedEndorserExtension)
	}
	if !a.Basis.valid() {
		return pkix.Extension{}, fmt.Errorf("%w: unknown basis %v", ErrMalformedEndorserExtension, a.Basis)
	}
	value, err := asn1.Marshal(endorserASN1{Tenant: a.Tenant, Principal: a.Principal, Basis: asn1.Enumerated(a.Basis)})
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("%w: %w", ErrMalformedEndorserExtension, err)
	}
	return pkix.Extension{Id: OIDEndorser, Value: value}, nil
}

// ParseEndorser reads the endorser extension from cert. found is false, with
// no error, when the certificate does not carry the extension.
func ParseEndorser(cert *x509.Certificate) (Endorser, bool, error) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDEndorser) {
			continue
		}
		var v endorserASN1
		rest, err := asn1.Unmarshal(ext.Value, &v)
		if err != nil {
			return Endorser{}, false, fmt.Errorf("%w: %w", ErrMalformedEndorserExtension, err)
		}
		if len(rest) != 0 {
			return Endorser{}, false, fmt.Errorf("%w: trailing data", ErrMalformedEndorserExtension)
		}
		if v.Principal == "" || v.Tenant == "" {
			return Endorser{}, false, fmt.Errorf("%w: empty principal or tenant", ErrMalformedEndorserExtension)
		}
		basis := Basis(v.Basis)
		if !basis.valid() {
			return Endorser{}, false, fmt.Errorf("%w: unknown basis %d", ErrMalformedEndorserExtension, int(v.Basis))
		}
		return Endorser{Tenant: v.Tenant, Principal: v.Principal, Basis: basis}, true, nil
	}
	return Endorser{}, false, nil
}
