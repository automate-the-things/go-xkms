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
	"context"
	"crypto"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/conformance"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// exchangeLies maps each way exchangeBackend misbehaves in the Import,
// Export and KeyAgreement sections to the failures the suite must report.
var exchangeLies = map[string][]string{
	"import-denied-but-works":    {"Import is denied but GetImportParameters returned <nil>"},
	"import-other-key":           {"ImportKey accepted tampered wrapped key material", "GetKey after ImportKey returned a key other than the imported one"},
	"import-refused-but-stored":  {"GetKey after a refused import: got <nil>"},
	"export-denied-but-works":    {"Export is denied but ExportKey returned <nil>"},
	"export-denied-wrong-error":  {"Export is denied but ExportKey returned " + backend.ErrExportToUnsupported.Error()},
	"export-ignores-policy":      {"ExportKey of a key not marked exportable: got <nil>"},
	"export-other-key":           {"ExportKeyTo ECDSA-P-256 released a key other than the requested one"},
	"export-unprovable":          {"nothing shows the export holds the key"},
	"agreement-denied-but-works": {"KeyAgreement is denied but DeriveSharedSecret returned <nil>"},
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
	case "import-denied-but-works", "export-unprovable":
		caps.Import = false
	case "export-denied-but-works", "export-denied-wrong-error", "export-to-refuses":
		caps.Export = false
	case "agreement-denied-but-works":
		caps.KeyAgreement = false
	case "refuses":
		caps.Import, caps.Export, caps.KeyAgreement = false, false, false
	}
	return caps
}

func (b *exchangeBackend) GetImportParameters(ctx context.Context, attrs *types.KeyAttributes, alg backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
	if b.mode == "refuses" {
		return nil, backend.ErrImportNotSupported
	}
	return b.SoftwareBackend.GetImportParameters(ctx, attrs, alg)
}

func (b *exchangeBackend) ImportKey(ctx context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	switch b.mode {
	case "refuses":
		return backend.ErrImportNotSupported
	case "import-other-key":
		_, err := b.GenerateKey(ctx, attrs)
		return err
	case "import-refused-but-stored":
		if err := b.SoftwareBackend.ImportKey(ctx, attrs, wrapped); err != nil {
			_, genErr := b.GenerateKey(ctx, attrs)
			return errors.Join(err, genErr)
		}
		return nil
	}
	return b.SoftwareBackend.ImportKey(ctx, attrs, wrapped)
}

func (b *exchangeBackend) ExportKey(ctx context.Context, attrs *types.KeyAttributes, alg backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
	switch b.mode {
	case "refuses", "export-to-refuses":
		return nil, backend.ErrExportNotSupported
	case "export-denied-wrong-error":
		return nil, backend.ErrExportToUnsupported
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
	secret, err := b.SoftwareBackend.DeriveSharedSecret(ctx, attrs, pub)
	if err == nil && b.mode == "agreement-other-secret" {
		secret[0] ^= 0x01
	}
	return secret, err
}

// TestConformance_Exchange passes a backend that denies import, export and
// key agreement with the typed errors, one whose export only it can unwrap,
// one that denies export with ExportKeyTo's own typed error, and one wrapping under a Target.WrapAlgorithm of its own.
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
