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

package conformance

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/wrapping"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/x25519"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// DefaultWrapAlgorithm wraps the key material of the Import and Export
// sections when Target.WrapAlgorithm is empty. It carries a key of any size.
const DefaultWrapAlgorithm = backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256

// importRefused reports whether err is a typed refusal of a denied Import.
func importRefused(err error) bool {
	return IsUnsupported(err) || errors.Is(err, backend.ErrImportNotSupported)
}

// exportRefused reports whether err is a typed refusal of a denied Export.
func exportRefused(err error) bool {
	return IsUnsupported(err) || errors.Is(err, backend.ErrExportNotSupported)
}

// exportToRefused reports whether err is a typed refusal of ExportKeyTo by a
// backend that denies Export. Only ExportKeyTo may answer with
// backend.ErrExportToUnsupported.
func exportToRefused(err error) bool {
	return exportRefused(err) || errors.Is(err, backend.ErrExportToUnsupported)
}

// localKey generates, outside the backend, a key of the shape attrs names.
func localKey(attrs *types.KeyAttributes) (crypto.Signer, error) {
	switch attrs.KeyAlgorithm {
	case x509.ECDSA:
		return ecdsa.GenerateKey(attrs.ECCAttributes.Curve, rand.Reader)
	case x509.Ed25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case x509.RSA:
		return rsa.GenerateKey(rand.Reader, attrs.RSAAttributes.KeySize)
	}
	return nil, fmt.Errorf("conformance: no local key generator for %s", attrs.KeyAlgorithm)
}

// localMaterial generates, outside the backend, a key of shape sh named
// attrs. It returns the key material to import, PKCS#8 or the bytes of a
// symmetric key, which the caller wipes, and the key's identity.
func localMaterial(sh shape, attrs *types.KeyAttributes) (material []byte, id crypto.PublicKey, err error) {
	switch {
	case sh.symmetric != "":
		if material, err = newSecret(sh.symmetric); err != nil {
			return nil, nil, err
		}
		if id, err = identifySecret(sh.symmetric, material); err != nil {
			secure.Wipe(material)
			return nil, nil, err
		}
		return material, id, nil
	case sh.quantum != "":
		return nil, nil, errNoPortableEncoding
	}
	local, err := localKey(attrs)
	if err != nil {
		return nil, nil, err
	}
	if material, err = x509.MarshalPKCS8PrivateKey(local); err != nil {
		return nil, nil, fmt.Errorf("encode the key: %w", err)
	}
	return material, local.Public(), nil
}

// importKey proves the Import capability: a claimed backend imports a key
// generated outside it, wrapped under its own import parameters, and then
// serves that key and no other; wrapped material altered in transit is
// refused and stores nothing. A denying backend either has no import methods
// or refuses each with the typed unsupported error. Each deletion is
// registered before the import, so a key stored by an import that then fails
// is still deleted from a live key service.
func (s *suite) importKey(t *testing.T) {
	importer, implements := s.kp.(backend.ImportBackend)
	if !implements {
		if s.caps.Import {
			t.Fatalf("conformance: Import is claimed but %T does not implement backend.ImportBackend", s.kp)
		}
		return
	}
	sh, ok := s.anyShape()
	if !ok {
		t.Fatal("conformance: no declared key shape to drive Import")
	}
	attrs, err := sh.attrs(uniqueCN(t, "import"), backend.KEY_TYPE_SIGNING)
	if err != nil {
		t.Fatal(err)
	}

	if !s.caps.Import {
		if _, err := importer.GetImportParameters(s.ctx(t), attrs, s.wrapAlgorithm); !importRefused(err) {
			t.Fatalf("conformance: Import is denied but GetImportParameters returned %v, want the typed unsupported error", err)
		}
		t.Cleanup(func() { s.cleanupKey(t, attrs) })
		err := importer.ImportKey(s.ctx(t), attrs, &backend.WrappedKeyMaterial{
			WrappedKey: []byte("conformance"), Algorithm: s.wrapAlgorithm,
		})
		if !importRefused(err) {
			t.Fatalf("conformance: Import is denied but ImportKey returned %v, want the typed unsupported error", err)
		}
		return
	}

	material, want, err := localMaterial(sh, attrs)
	if err != nil {
		t.Fatalf("conformance: make the %s key to import: %v", sh.name, err)
	}
	defer secure.Wipe(material)

	t.Run("Tampered", func(t *testing.T) {
		attrs, err := sh.attrs(uniqueCN(t, "import-tampered"), backend.KEY_TYPE_SIGNING)
		if err != nil {
			t.Fatal(err)
		}
		wrapped := s.wrapForImport(t, importer, attrs, material)
		tampered := *wrapped
		tampered.WrappedKey = bytes.Clone(wrapped.WrappedKey)
		tampered.WrappedKey[len(tampered.WrappedKey)-1] ^= 0x01
		t.Cleanup(func() { s.cleanupKey(t, attrs) })
		if err := importer.ImportKey(s.ctx(t), attrs, &tampered); err == nil {
			t.Fatal("conformance: ImportKey accepted tampered wrapped key material")
		}
		if _, err := s.read(s.ctx(t), sh, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
			t.Fatalf("conformance: %s after a refused import: got %v, want backend.ErrKeyNotFound", sh.op("GetKey"), err)
		}
	})

	t.Run(sh.name, func(t *testing.T) {
		wrapped := s.wrapForImport(t, importer, attrs, material)
		s.importAndCheck(t, importer, sh, attrs, wrapped, want)
	})
}

// wrapForImport wraps material under import parameters the backend issues
// for attrs.
func (s *suite) wrapForImport(t *testing.T, importer backend.ImportBackend, attrs *types.KeyAttributes, material []byte) *backend.WrappedKeyMaterial {
	t.Helper()
	params, err := importer.GetImportParameters(s.ctx(t), attrs, s.wrapAlgorithm)
	if err != nil {
		t.Fatalf("conformance: GetImportParameters %s: %v", s.wrapAlgorithm, err)
	}
	wrapped, err := importer.WrapKey(s.ctx(t), material, params)
	if err != nil {
		t.Fatalf("conformance: WrapKey %s: %v", s.wrapAlgorithm, err)
	}
	if wrapped == nil || len(wrapped.WrappedKey) == 0 {
		t.Fatal("conformance: WrapKey returned no wrapped key and no error")
	}
	if bytes.Contains(wrapped.WrappedKey, material) {
		t.Fatal("conformance: WrapKey returned the key material in the clear")
	}
	return wrapped
}

// importAndCheck imports wrapped as attrs and checks that the backend then
// holds the key of shape sh whose identity is want, and that the key works.
func (s *suite) importAndCheck(t *testing.T, importer backend.ImportBackend, sh shape, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial, want crypto.PublicKey) {
	t.Helper()
	t.Cleanup(func() { s.cleanupKey(t, attrs) })
	if err := importer.ImportKey(s.ctx(t), attrs, wrapped); err != nil {
		t.Fatalf("conformance: ImportKey: %v", err)
	}
	got, err := s.read(s.ctx(t), sh, attrs)
	if err != nil {
		t.Fatalf("conformance: %s after ImportKey: %v", sh.op("GetKey"), err)
	}
	if isOpaque(got) {
		t.Fatalf("conformance: Import is claimed but the %s key does not show its bytes, so nothing shows it is the imported one", sh.name)
	}
	if !samePublicKey(want, got) {
		t.Fatalf("conformance: %s after ImportKey returned a key other than the imported one", sh.op("GetKey"))
	}
	if err := s.use(t, sh, attrs, want); err != nil {
		t.Fatalf("conformance: the imported key: %v", err)
	}
}

// export proves the Export capability: a claimed backend releases an
// exportable key only wrapped, the wrapped key unwraps to the generated key,
// and a key not marked exportable is refused with
// backend.ErrKeyNotExportable. Each method has its own proof: ExportKey by
// importing the export back, which needs the Import capability, and
// ExportKeyTo, when the backend can wrap for a foreign destination, by an
// unwrap outside the backend. A denying backend either has no export methods
// or refuses an exportable key with the typed unsupported error.
func (s *suite) export(t *testing.T) {
	exporter, implements := s.kp.(backend.ExportBackend)
	if !implements {
		if s.caps.Export {
			t.Fatalf("conformance: Export is claimed but %T does not implement backend.ExportBackend", s.kp)
		}
		return
	}
	sh, ok := s.anyShape()
	if !ok {
		t.Fatal("conformance: no declared key shape to drive Export")
	}
	recipient, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("conformance: generate the export recipient key: %v", err)
	}
	dst := &backend.ImportParameters{WrappingPublicKey: &recipient.PublicKey, Algorithm: s.wrapAlgorithm}

	if !s.caps.Export {
		attrs, _ := s.generate(t, sh, "noexport", backend.KEY_TYPE_SIGNING)
		attrs.Exportable = true
		if _, err := exporter.ExportKey(s.ctx(t), attrs, s.wrapAlgorithm); !exportRefused(err) {
			t.Fatalf("conformance: Export is denied but ExportKey returned %v, want the typed unsupported error", err)
		}
		if _, err := exporter.ExportKeyTo(s.ctx(t), attrs, dst); !exportToRefused(err) {
			t.Fatalf("conformance: Export is denied but ExportKeyTo returned %v, want the typed unsupported error", err)
		}
		return
	}

	t.Run("NotExportable", func(t *testing.T) {
		attrs, _ := s.generate(t, sh, "export-refused", backend.KEY_TYPE_SIGNING)
		if _, err := exporter.ExportKey(s.ctx(t), attrs, s.wrapAlgorithm); !errors.Is(err, backend.ErrKeyNotExportable) {
			t.Fatalf("conformance: ExportKey of a key not marked exportable: got %v, want backend.ErrKeyNotExportable", err)
		}
		_, err := exporter.ExportKeyTo(s.ctx(t), attrs, dst)
		if !errors.Is(err, backend.ErrKeyNotExportable) && !errors.Is(err, backend.ErrExportToUnsupported) {
			t.Fatalf("conformance: ExportKeyTo of a key not marked exportable: got %v, want backend.ErrKeyNotExportable", err)
		}
	})

	t.Run(sh.name, func(t *testing.T) {
		exportable := sh
		exportable.attrs = func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
			attrs, err := sh.attrs(cn, keyType)
			if err == nil {
				attrs.Exportable = true
			}
			return attrs, err
		}
		attrs, want := s.generate(t, exportable, "export", backend.KEY_TYPE_SIGNING)
		if isOpaque(want) {
			t.Fatalf("conformance: Export is claimed but the %s key does not show its bytes, so nothing shows the export holds it", sh.name)
		}

		wrapped, err := exporter.ExportKey(s.ctx(t), attrs, s.wrapAlgorithm)
		if err != nil {
			t.Fatalf("conformance: ExportKey %s: %v", sh.name, err)
		}
		if wrapped == nil || len(wrapped.WrappedKey) == 0 {
			t.Fatalf("conformance: ExportKey %s returned no wrapped key and no error", sh.name)
		}
		if importer, ok := s.kp.(backend.ImportBackend); ok && s.caps.Import {
			copyAttrs, err := sh.attrs(uniqueCN(t, "export-copy"), backend.KEY_TYPE_SIGNING)
			if err != nil {
				t.Fatal(err)
			}
			s.importAndCheck(t, importer, sh, copyAttrs, wrapped, want)
		} else {
			// An honest ExportKeyTo proves nothing about ExportKey.
			t.Errorf("conformance: ExportKey is not proved: Export is claimed but %T cannot import its own export, so nothing shows the export holds the key", s.kp)
		}

		sent, err := exporter.ExportKeyTo(s.ctx(t), attrs, dst)
		switch {
		case errors.Is(err, backend.ErrExportToUnsupported):
		case err != nil:
			t.Fatalf("conformance: ExportKeyTo %s: %v", sh.name, err)
		case sent == nil:
			t.Fatalf("conformance: ExportKeyTo %s returned no wrapped key and no error", sh.name)
		default:
			got, err := unwrapIdentity(sh, sent.WrappedKey, recipient, s.wrapAlgorithm)
			if err != nil {
				t.Fatalf("conformance: ExportKeyTo %s: %v", sh.name, err)
			}
			if !samePublicKey(want, got) {
				t.Fatalf("conformance: ExportKeyTo %s released a key other than the requested one", sh.name)
			}
		}
	})
}

// unwrapIdentity unwraps a key of shape sh with the recipient's key, a
// PKCS#8 private key or the bytes of a symmetric one, and returns its
// identity.
func unwrapIdentity(sh shape, wrapped []byte, recipient *rsa.PrivateKey, alg backend.WrappingAlgorithm) (crypto.PublicKey, error) {
	var material []byte
	var err error
	switch alg {
	case backend.WrappingAlgorithmRSAES_OAEP_SHA_1, backend.WrappingAlgorithmRSAES_OAEP_SHA_256:
		material, err = wrapping.UnwrapRSAOAEP(wrapped, recipient, alg)
	case backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1, backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256:
		material, err = wrapping.UnwrapRSAAES(wrapped, recipient, alg)
	default:
		return nil, fmt.Errorf("the suite cannot unwrap %s", alg)
	}
	if err != nil {
		return nil, fmt.Errorf("unwrap the exported key: %w", err)
	}
	defer secure.Wipe(material)
	switch {
	case sh.symmetric != "":
		return identifySecret(sh.symmetric, material)
	case sh.quantum != "":
		return nil, errNoPortableEncoding
	}
	key, err := x509.ParsePKCS8PrivateKey(material)
	if err != nil {
		return nil, fmt.Errorf("parse the exported key: %w", err)
	}
	return sh.identity(key)
}

// keyAgreement proves the KeyAgreement capability: for every declared ECDSA
// curve, and X25519 when declared, the key is on that curve and the secret the backend derives equals the
// one the peer derives from the backend's public key. A denying backend
// either has no DeriveSharedSecret or refuses it with the typed unsupported
// error.
func (s *suite) keyAgreement(t *testing.T) {
	agreer, implements := s.kp.(types.KeyAgreement)
	if !implements {
		if s.caps.KeyAgreement {
			t.Fatalf("conformance: KeyAgreement is claimed but %T does not implement types.KeyAgreement", s.kp)
		}
		return
	}
	if !s.caps.KeyAgreement {
		sh, ok := s.anyShape()
		if !ok {
			t.Fatal("conformance: no declared key shape to drive the KeyAgreement denial")
		}
		attrs, id := s.generate(t, sh, "noagree", backend.KEY_TYPE_ENCRYPTION)
		if _, err := agreer.DeriveSharedSecret(s.ctx(t), attrs, id); !IsUnsupported(err) {
			t.Fatalf("conformance: KeyAgreement is denied but DeriveSharedSecret returned %v, want the typed unsupported error", err)
		}
		return
	}

	var shapes []shape
	for _, sh := range s.asymmetricShapes() {
		attrs, err := sh.attrs("conformance-shape", backend.KEY_TYPE_ENCRYPTION)
		if err != nil {
			t.Fatal(err)
		}
		if attrs.KeyAlgorithm == x509.ECDSA {
			shapes = append(shapes, sh)
		}
	}
	if s.caps.KeyAlgorithms.X25519 {
		shapes = append(shapes, shape{name: "X25519", attrs: func(cn string, keyType types.KeyType) (*types.KeyAttributes, error) {
			return &types.KeyAttributes{
				CN:               cn,
				KeyType:          keyType,
				StoreType:        s.storeType,
				X25519Attributes: &types.X25519Attributes{},
			}, nil
		}})
	}
	if len(shapes) == 0 {
		t.Fatal("conformance: KeyAgreement is claimed but KeyAlgorithms declares neither an ECDSA curve nor X25519")
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			attrs, id := s.generate(t, sh, "agree", backend.KEY_TYPE_ENCRYPTION)
			if err := checkShape(sh.name, id); err != nil {
				t.Fatal(err)
			}
			peer, want, err := peerSecret(id)
			if err != nil {
				t.Fatalf("conformance: key agreement with the %s key: %v", sh.name, err)
			}
			got, err := agreer.DeriveSharedSecret(s.ctx(t), attrs, peer)
			if err != nil {
				t.Fatalf("conformance: DeriveSharedSecret %s: %v", sh.name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("conformance: DeriveSharedSecret %s differs from the secret its peer derives", sh.name)
			}
		})
	}
}

// peerSecret generates a peer key on the curve of pub and returns the peer's
// public key, in the form DeriveSharedSecret takes, with the secret the peer
// derives from pub.
func peerSecret(pub crypto.PublicKey) (peer crypto.PublicKey, secret []byte, err error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		own, err := ecdsa.GenerateKey(k.Curve, rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generate the peer key: %w", err)
		}
		private, err := own.ECDH()
		if err != nil {
			return nil, nil, fmt.Errorf("convert the peer key: %w", err)
		}
		remote, err := k.ECDH()
		if err != nil {
			return nil, nil, fmt.Errorf("convert the backend's public key: %w", err)
		}
		secret, err := private.ECDH(remote)
		if err != nil {
			return nil, nil, fmt.Errorf("derive the peer's secret: %w", err)
		}
		return &own.PublicKey, secret, nil
	case *x25519.PublicKeyStorage:
		own, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generate the peer key: %w", err)
		}
		peer, err := x25519.NewPublicKeyStorage(own.PublicKey())
		if err != nil {
			return nil, nil, fmt.Errorf("encode the peer key: %w", err)
		}
		secret, err := own.ECDH(k.PublicKey())
		if err != nil {
			return nil, nil, fmt.Errorf("derive the peer's secret: %w", err)
		}
		return peer, secret, nil
	}
	return nil, nil, fmt.Errorf("no key agreement with a %T public key", pub)
}
