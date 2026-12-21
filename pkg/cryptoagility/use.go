// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cryptoagility

import (
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ErrUnknownUse is returned for a use outside the table of contract §3.
var ErrUnknownUse = errors.New("cryptoagility: unknown use")

// Use is one cryptographic parameter of contract §3: what the stack uses
// an algorithm for. A row of §3 that carries two parameters (a unit
// certificate's key algorithm and curve) is two uses.
type Use string

// Uses of contract §3 whose default is a name of the identifier table.
//
// Three rows of §3 are not uses yet: the image layer cipher (the ocicrypt
// default cipher), LUKS2 volumes (aes-xts-plain64) and transparency-log
// heads (the log key's algorithm). Their defaults are a format's own
// value or the key's algorithm, not a name of §1; they join when the rows
// that enforce them (plan slice 5) name them.
const (
	// UseKeyReleaseWrap: the key-encapsulation suite of a key release
	// (attested-key-release).
	UseKeyReleaseWrap Use = "key-release-wrap"
	// UseEvidenceBindingDigest: the hash binding evidence to a release.
	UseEvidenceBindingDigest Use = "evidence-binding-digest"
	// UseMeasurementLogDigest: the hash of measurement log entries.
	UseMeasurementLogDigest Use = "measurement-log-digest"
	// UseImageLayerKeyWrap: the key wrap or suite of an image layer key
	// (image-key-wrap).
	UseImageLayerKeyWrap Use = "image-layer-key-wrap"
	// UseSignedDocument: the signature algorithm, or hybrid pair, of a
	// signed document of the stack.
	UseSignedDocument Use = "signed-document"
	// UseUnitCertificateKey: the subject key algorithm of a unit or node
	// certificate.
	UseUnitCertificateKey Use = "unit-certificate-key"
	// UseUnitCertificateCurve: the subject key curve of a unit or node
	// certificate.
	UseUnitCertificateCurve Use = "unit-certificate-curve"
	// UseServiceAccountToken: the signature algorithm of a Kubernetes
	// service-account token.
	UseServiceAccountToken Use = "service-account-token"
	// UseStateDataKey: the data key algorithm of OpenTofu state and plan
	// files (state-key-provider), wrapped under the tenant state key.
	UseStateDataKey Use = "state-data-key"
	// UseStoredSecret: the AEAD of stored secrets and sealed blobs.
	UseStoredSecret Use = "stored-secret"
	// UseKeyServiceWrap: the key wrap between keys in the key service.
	UseKeyServiceWrap Use = "key-service-wrap"
)

// useInfo is one row of the use table.
type useInfo struct {
	use Use
	// kinds are the kinds a name of the use may be, in order; their name
	// spaces do not overlap.
	kinds []Kind
	// defaults are tried in order: the first one in the allowed set is
	// the default (§3 gives a second default for a wrap to an RSA key).
	defaults []Name
}

// useTable is contract §3.
var useTable = []useInfo{
	{UseKeyReleaseWrap, []Kind{KindSuite},
		[]Name{Name(dhkemPrefix + string(types.CurveP256) + suiteSeparator +
			hkdfPrefix + string(types.HashSHA256) + suiteSeparator + string(types.AEADAES256GCM))}},
	{UseEvidenceBindingDigest, []Kind{KindHash}, []Name{Name(types.HashSHA512)}},
	{UseMeasurementLogDigest, []Kind{KindHash}, []Name{Name(types.HashSHA384)}},
	{UseImageLayerKeyWrap, []Kind{KindKeyWrap, KindSuite}, []Name{Name(types.WrapAES256KWP)}},
	{UseStateDataKey, []Kind{KindAEAD}, []Name{Name(types.AEADAES256GCM)}},
	{UseSignedDocument, []Kind{KindSignature}, []Name{Name(types.SigECDSAWithSHA384)}},
	{UseUnitCertificateKey, []Kind{KindKeyAlgorithm}, []Name{Name(types.AlgorithmECDSA)}},
	{UseUnitCertificateCurve, []Kind{KindCurve}, []Name{Name(types.CurveP256)}},
	{UseServiceAccountToken, []Kind{KindSignature}, []Name{Name(types.SigECDSAWithSHA256)}},
	{UseStoredSecret, []Kind{KindAEAD}, []Name{Name(types.AEADAES256GCM)}},
	{UseKeyServiceWrap, []Kind{KindKeyWrap},
		[]Name{Name(types.WrapAES256KWP), Name(types.WrapRSAOAEPSHA256)}},
}

var useIndex = func() map[Use]useInfo {
	idx := make(map[Use]useInfo, len(useTable))
	for _, u := range useTable {
		idx[u.use] = u
	}
	return idx
}()

// Uses returns every use, in the order of contract §3.
func Uses() []Use {
	out := make([]Use, 0, len(useTable))
	for _, u := range useTable {
		out = append(out, u.use)
	}
	return out
}

// ParseUse returns the use named s, matched exactly.
func ParseUse(s string) (Use, error) {
	if _, ok := useIndex[Use(s)]; !ok {
		return "", fmt.Errorf("%w: %q", ErrUnknownUse, s)
	}
	return Use(s), nil
}

// Kinds returns the kinds a name of the use may be; nil for an unknown use.
func (u Use) Kinds() []Kind {
	info, ok := useIndex[u]
	if !ok {
		return nil
	}
	return append([]Kind(nil), info.kinds...)
}

// Defaults returns the use's defaults of contract §3 in order: the first
// one in the allowed set is the default. Nil for an unknown use.
func (u Use) Defaults() []Name {
	info, ok := useIndex[u]
	if !ok {
		return nil
	}
	return append([]Name(nil), info.defaults...)
}

// KindOf returns the kind the name fills for the use: the first of the
// use's kinds the name parses as.
func (u Use) KindOf(name Name) (Kind, error) {
	info, ok := useIndex[u]
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrUnknownUse, string(u))
	}
	var first error
	for _, k := range info.kinds {
		if _, err := ParseName(k, string(name)); err == nil {
			return k, nil
		} else if first == nil {
			first = err
		}
	}
	return 0, fmt.Errorf("use %s: %w", u, first)
}

// outsideFIPS reports whether a valid name of the kind is implemented
// outside the Go Cryptographic Module.
func outsideFIPS(kind Kind, name Name) bool {
	if kind == KindSuite {
		s, err := ParseSuite(string(name))
		return err == nil && s.OutsideFIPSModule()
	}
	id, err := Lookup(kind, name)
	return err == nil && id.OutsideFIPSModule
}
