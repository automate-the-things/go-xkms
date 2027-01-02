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

package conformance_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errStoredThenFailed is the answer of an import that stored its key first.
var errStoredThenFailed = errors.New("stored the key, then failed")

// exchangeLies maps each way exchangeBackend misbehaves in the Import,
// Export and KeyAgreement sections to the failures the suite must report.
var exchangeLies = map[string][]string{
	"import-denied-but-works":    {"Import is denied but GetImportParameters returned <nil>"},
	"import-other-key":           {"ImportKey accepted tampered wrapped key material", "GetKey after ImportKey returned a key other than the imported one"},
	"import-refused-but-stored":  {"GetKey after a refused import: got <nil>", "lying backend: deleted conformance-import-tampered-"},
	"import-denied-but-stored":   {"Import is denied but ImportKey returned " + errStoredThenFailed.Error(), "lying backend: deleted conformance-import-"},
	"import-stored-then-fails":   {"ImportKey: " + errStoredThenFailed.Error(), "lying backend: deleted conformance-import-"},
	"import-wrap-leaks":          {"WrapKey returned the key material in the clear"},
	"export-denied-but-works":    {"Export is denied but ExportKey returned <nil>"},
	"export-denied-wrong-error":  {"Export is denied but ExportKey returned " + backend.ErrExportToUnsupported.Error()},
	"export-ignores-policy":      {"ExportKey of a key not marked exportable: got <nil>"},
	"export-other-key":           {"ExportKeyTo ECDSA-P-256 released a key other than the requested one"},
	"export-garbage-key":         {"ExportKey is not proved"},
	"export-unprovable":          {"nothing shows the export holds the key"},
	"agreement-denied-but-works": {"KeyAgreement is denied but DeriveSharedSecret returned <nil>"},
	"agreement-p256-for-x25519":  {"KeyAgreement/X25519", "generated ECDSA-P-256, want X25519"},
	"agreement-p256-for-p384":    {"KeyAgreement/ECDSA-P-384", "generated ECDSA-P-256, want ECDSA-P-384"},
	"agreement-other-secret":     {"DeriveSharedSecret ECDSA-P-256 differs from the secret its peer derives", "DeriveSharedSecret X25519 differs"},
}

// exchangeBackend is the software backend with its key-exchange methods
// altered as mode names. "refuses" denies all three capabilities with the
// typed errors; "export-bound" exports only under its own wrapping key;
// "export-to-refuses" denies Export and answers ExportKeyTo with
// backend.ErrExportToUnsupported, as the cloud key services do.
type exchangeBackend struct {
	*software.SoftwareBackend
	mode string

	// leaked is the key material the import-wrap-leaks mode was given.
	leaked []byte
}

func newExchange(t *testing.T, mode string) *exchangeBackend {
	t.Helper()
	sb, ok := newSoftware(t).(*software.SoftwareBackend)
	if !ok {
		t.Fatal("software.NewBackend did not return a *software.SoftwareBackend")
	}
	return &exchangeBackend{SoftwareBackend: sb, mode: mode}
}

func (b *exchangeBackend) Capabilities() types.Capabilities {
	caps := b.SoftwareBackend.Capabilities()
	switch b.mode {
	case "import-denied-but-works", "import-denied-but-stored", "export-unprovable", "export-garbage-key":
		caps.Import = false
	case "export-denied-but-works", "export-denied-wrong-error", "export-to-refuses":
		caps.Export = false
	case "agreement-denied-but-works":
		caps.KeyAgreement = false
	case "refuses":
		caps.Import, caps.Export, caps.KeyAgreement = false, false, false
		// An X25519 key has no use but key agreement.
		caps.KeyAlgorithms.X25519 = false
	}
	return caps
}

// remap swaps, in the two agreement-p256 modes, the requested key for an
// ECDSA P-256 one of the same name.
func (b *exchangeBackend) remap(attrs *types.KeyAttributes) *types.KeyAttributes {
	switch {
	case b.mode == "agreement-p256-for-x25519" && attrs.X25519Attributes != nil:
	case b.mode == "agreement-p256-for-p384" && attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve == elliptic.P384():
	default:
		return attrs
	}
	c := *attrs
	c.X25519Attributes = nil
	c.KeyAlgorithm = x509.ECDSA
	c.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P256()}
	return &c
}

func (b *exchangeBackend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return b.SoftwareBackend.GenerateKey(ctx, b.remap(attrs))
}

func (b *exchangeBackend) GetImportParameters(ctx context.Context, attrs *types.KeyAttributes, alg backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
	switch b.mode {
	case "refuses", "import-denied-but-stored", "export-garbage-key":
		return nil, backend.ErrImportNotSupported
	}
	return b.SoftwareBackend.GetImportParameters(ctx, attrs, alg)
}

// WrapKey puts, in the import-wrap-leaks mode, the key material in front of the
// wrapped key and clears the slice the caller gave it in.
func (b *exchangeBackend) WrapKey(ctx context.Context, material []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	if b.mode != "import-wrap-leaks" {
		return b.SoftwareBackend.WrapKey(ctx, material, params)
	}
	if b.leaked == nil {
		b.leaked = bytes.Clone(material)
	}
	clear(material)
	wrapped, err := b.SoftwareBackend.WrapKey(ctx, b.leaked, params)
	if err != nil {
		return nil, err
	}
	wrapped.WrappedKey = append(bytes.Clone(b.leaked), wrapped.WrappedKey...)
	return wrapped, nil
}

func (b *exchangeBackend) ImportKey(ctx context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	switch b.mode {
	case "refuses", "export-garbage-key":
		return backend.ErrImportNotSupported
	case "import-other-key":
		_, err := b.GenerateKey(ctx, attrs)
		return err
	case "import-denied-but-stored":
		_, err := b.GenerateKey(ctx, attrs)
		return errors.Join(errStoredThenFailed, err)
	case "import-stored-then-fails":
		if err := b.SoftwareBackend.ImportKey(ctx, attrs, wrapped); err != nil {
			return err
		}
		return errStoredThenFailed
	case "import-wrap-leaks":
		stripped := *wrapped
		stripped.WrappedKey = bytes.TrimPrefix(wrapped.WrappedKey, b.leaked)
		wrapped = &stripped
	case "import-refused-but-stored":
		if err := b.SoftwareBackend.ImportKey(ctx, attrs, wrapped); err != nil {
			_, genErr := b.GenerateKey(ctx, attrs)
			return errors.Join(err, genErr)
		}
		return nil
	}
	return b.SoftwareBackend.ImportKey(ctx, attrs, wrapped)
}

// DeleteKey reports, in the modes whose import stores a key and fails, each
// key it deleted.
func (b *exchangeBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	err := b.SoftwareBackend.DeleteKey(ctx, b.remap(attrs))
	switch b.mode {
	case "import-refused-but-stored", "import-denied-but-stored", "import-stored-then-fails":
		if err == nil {
			fmt.Fprintf(os.Stderr, "lying backend: deleted %s\n", attrs.CN)
		}
	}
	return err
}

func (b *exchangeBackend) ExportKey(ctx context.Context, attrs *types.KeyAttributes, alg backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
	switch b.mode {
	case "refuses", "export-to-refuses":
		return nil, backend.ErrExportNotSupported
	case "export-denied-wrong-error":
		return nil, backend.ErrExportToUnsupported
	case "export-garbage-key":
		wrapped, err := b.SoftwareBackend.ExportKey(ctx, attrs, alg)
		if err == nil {
			wrapped.WrappedKey = []byte("garbage")
		}
		return wrapped, err
	case "export-ignores-policy":
		open := *attrs
		open.Exportable = true
		attrs = &open
	}
	return b.SoftwareBackend.ExportKey(ctx, attrs, alg)
}

func (b *exchangeBackend) ExportKeyTo(ctx context.Context, attrs *types.KeyAttributes, dst *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	switch b.mode {
	case "refuses":
		return nil, backend.ErrExportNotSupported
	case "export-bound", "export-unprovable", "export-to-refuses", "export-denied-wrong-error":
		return nil, backend.ErrExportToUnsupported
	case "export-other-key":
		other := *attrs
		other.CN += "-other"
		if _, err := b.GenerateKey(ctx, &other); err != nil {
			return nil, err
		}
		attrs = &other
	}
	return b.SoftwareBackend.ExportKeyTo(ctx, attrs, dst)
}

func (b *exchangeBackend) DeriveSharedSecret(ctx context.Context, attrs *types.KeyAttributes, pub crypto.PublicKey) ([]byte, error) {
	if b.mode == "refuses" {
		return nil, backend.ErrOperationNotSupported
	}
	secret, err := b.SoftwareBackend.DeriveSharedSecret(ctx, b.remap(attrs), pub)
	if err == nil && b.mode == "agreement-other-secret" {
		secret[0] ^= 0x01
	}
	return secret, err
}

// agreementOnly is the software backend cut down to its key-agreement keys:
// it holds ECDSA curves and X25519, and neither signs nor decrypts.
type agreementOnly struct{ *software.SoftwareBackend }

func (b agreementOnly) Capabilities() types.Capabilities {
	caps := b.SoftwareBackend.Capabilities()
	caps.Signing, caps.Decryption = false, false
	caps.QuantumSigning, caps.KeyEncapsulation = false, false
	caps.KeyAlgorithms.RSAKeySizes = nil
	caps.KeyAlgorithms.Ed25519 = false
	caps.KeyAlgorithms.MLDSA, caps.KeyAlgorithms.MLKEM = nil, nil
	return caps
}

func (b agreementOnly) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs.ECCAttributes == nil && attrs.X25519Attributes == nil {
		return nil, backend.ErrOperationNotSupported
	}
	return b.SoftwareBackend.GenerateKey(ctx, attrs)
}

func (agreementOnly) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	return nil, backend.ErrOperationNotSupported
}

func (agreementOnly) Decrypter(context.Context, *types.KeyAttributes) (crypto.Decrypter, error) {
	return nil, backend.ErrOperationNotSupported
}

// TestConformance_AgreementOnly passes a backend whose ECDSA keys only agree
// secrets: its declared curves are proved by that and not by a signature.
func TestConformance_AgreementOnly(t *testing.T) {
	conformance.Run(t, conformance.Target{
		New: func(t *testing.T) types.KeyProvider {
			return agreementOnly{newExchange(t, "honest").SoftwareBackend}
		},
	})
}

// TestConformance_Exchange passes a backend that denies import, export and
// key agreement with the typed errors, one whose export only it can unwrap,
// one that denies export with ExportKeyTo's own typed error, and one wrapping
// under a Target.WrapAlgorithm of its own.
func TestConformance_Exchange(t *testing.T) {
	for _, tc := range []struct {
		mode string
		alg  backend.WrappingAlgorithm
	}{
		{mode: "refuses"},
		{mode: "export-bound"},
		{mode: "export-to-refuses"},
		{mode: "honest", alg: backend.WrappingAlgorithmRSAES_OAEP_SHA_256},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			conformance.Run(t, conformance.Target{
				New:           func(t *testing.T) types.KeyProvider { return newExchange(t, tc.mode) },
				WrapAlgorithm: tc.alg,
			})
		})
	}
}
