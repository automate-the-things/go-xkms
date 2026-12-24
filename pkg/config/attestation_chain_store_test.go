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

package config_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
)

// issuedChain returns a CA root and a leaf it signed.
func issuedChain(t *testing.T, name string) (root, leaf *x509.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	if root, err = x509.ParseCertificate(der); err != nil {
		t.Fatalf("parse root: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() + 1),
		Subject:      pkix.Name{CommonName: name + " leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err = x509.CreateCertificate(rand.Reader, leafTmpl, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	if leaf, err = x509.ParseCertificate(der); err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return root, leaf
}

// TestAttestationConfigVerifiers_ChainAnchoredOverPersistedStore: CSR
// appraisal (VerifyChainAnchored, as pkg/xkms servicer_ca runs it) trusts a
// chain anchored at a root installed in the persisted store under the
// format's purpose, and refuses it once that root is quarantined.
func TestAttestationConfigVerifiers_ChainAnchoredOverPersistedStore(t *testing.T) {
	configRoot := selfSignedRoot(t, "config-root")
	path := filepath.Join(t.TempDir(), "config-root.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: configRoot.Raw}), 0o600); err != nil {
		t.Fatalf("write root: %v", err)
	}
	store, err := compose.BuildTrustRootStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	if err != nil {
		t.Fatalf("BuildTrustRootStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	storeRoot, leaf := issuedChain(t, "store-only-tpm-root")
	ctx := context.Background()
	if err := store.Add(ctx, storeRoot, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}); err != nil {
		t.Fatalf("store.Add: %v", err)
	}

	cfg := &config.AttestationConfig{
		Formats: map[string]*truststore.Config{"tpm2": {ExternalRootPaths: []string{path}}},
	}
	verifiers, err := cfg.Verifiers(store)
	if err != nil {
		t.Fatalf("Verifiers(store): %v", err)
	}
	v := verifiers["tpm2"]
	stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, storeRoot}}
	if err := v.VerifyChainAnchored(stmt, nil); err != nil {
		t.Fatalf("a chain anchored at a store root is refused: %v", err)
	}

	if _, err := store.SetPurpose(ctx, truststore.Fingerprint(storeRoot), truststore.PurposeSynced); err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	if err := v.VerifyChainAnchored(stmt, nil); err == nil {
		t.Fatal("a chain anchored at a quarantined root still verifies")
	}
}

// writeRootPEM writes root to a PEM file and returns its path.
func writeRootPEM(t *testing.T, root *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600); err != nil {
		t.Fatalf("write root: %v", err)
	}
	return path
}

// TestAttestationConfigVerifiers_StoreAuthoritativeOverConfigRoots: with a
// store configured, the persisted store is the only anchor source for
// chain appraisal. A root present in both the config file and the store is
// refused once quarantined in the store, a root quarantined before startup
// stays quarantined, and a config-only root is imported into the store once
// under the format's purpose.
func TestAttestationConfigVerifiers_StoreAuthoritativeOverConfigRoots(t *testing.T) {
	ctx := context.Background()
	newStore := func(t *testing.T) *truststore.DAOStore {
		t.Helper()
		store, err := compose.BuildTrustRootStore(daotestutil.NewGuardedMemoryDAOFactory(t))
		if err != nil {
			t.Fatalf("BuildTrustRootStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}

	t.Run("in both sources, quarantined after startup", func(t *testing.T) {
		store := newStore(t)
		root, leaf := issuedChain(t, "shared-tpm-root")
		if err := store.Add(ctx, root, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}); err != nil {
			t.Fatalf("store.Add: %v", err)
		}
		cfg := &config.AttestationConfig{
			Formats: map[string]*truststore.Config{"tpm2": {ExternalRootPaths: []string{writeRootPEM(t, root)}}},
		}
		verifiers, err := cfg.Verifiers(store)
		if err != nil {
			t.Fatalf("Verifiers(store): %v", err)
		}
		stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, root}}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err != nil {
			t.Fatalf("chain refused before quarantine: %v", err)
		}
		if _, err := store.SetPurpose(ctx, truststore.Fingerprint(root), truststore.PurposeSynced); err != nil {
			t.Fatalf("quarantine: %v", err)
		}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err == nil {
			t.Fatal("a root quarantined in the store still verifies through its config copy")
		}
	})

	t.Run("quarantined in the store before startup", func(t *testing.T) {
		store := newStore(t)
		root, leaf := issuedChain(t, "prequarantined-tpm-root")
		if err := store.Add(ctx, root, &truststore.AddCertificateOptions{Purpose: truststore.PurposeSynced}); err != nil {
			t.Fatalf("store.Add: %v", err)
		}
		cfg := &config.AttestationConfig{
			Formats: map[string]*truststore.Config{"tpm2": {ExternalRootPaths: []string{writeRootPEM(t, root)}}},
		}
		verifiers, err := cfg.Verifiers(store)
		if err != nil {
			t.Fatalf("Verifiers(store): %v", err)
		}
		stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, root}}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err == nil {
			t.Fatal("startup import lifted the store quarantine of a configured root")
		}
	})

	t.Run("config-only root is imported under the format purpose", func(t *testing.T) {
		store := newStore(t)
		root, leaf := issuedChain(t, "config-only-tpm-root")
		cfg := &config.AttestationConfig{
			Formats: map[string]*truststore.Config{"tpm2": {ExternalRootPaths: []string{writeRootPEM(t, root)}}},
		}
		verifiers, err := cfg.Verifiers(store)
		if err != nil {
			t.Fatalf("Verifiers(store): %v", err)
		}
		stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, root}}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err != nil {
			t.Fatalf("imported config root refused: %v", err)
		}
		if _, err := store.SetPurpose(ctx, truststore.Fingerprint(root), truststore.PurposeSynced); err != nil {
			t.Fatalf("config root not imported into the store: %v", err)
		}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err == nil {
			t.Fatal("an imported config root quarantined in the store still verifies")
		}
	})
}

// TestAttestationConfigVerifiers_RemovedConfigRootStaysRemoved: a config
// root is imported into the store once. Removing it from the store must
// survive a rebuild of the verifiers (the next startup) while the root is
// still in the config file: the rebuild must not import it again, and a
// root quarantined and then removed must not come back as trusted. An
// operator may still add it back on purpose.
func TestAttestationConfigVerifiers_RemovedConfigRootStaysRemoved(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, cn string) (*truststore.DAOStore, *config.AttestationConfig, *x509.Certificate, *attestation.AttestationStatement) {
		t.Helper()
		store, err := compose.BuildTrustRootStore(daotestutil.NewGuardedMemoryDAOFactory(t))
		if err != nil {
			t.Fatalf("BuildTrustRootStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		root, leaf := issuedChain(t, cn)
		cfg := &config.AttestationConfig{
			Formats: map[string]*truststore.Config{"tpm2": {ExternalRootPaths: []string{writeRootPEM(t, root)}}},
		}
		stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, root}}
		verifiers, err := cfg.Verifiers(store)
		if err != nil {
			t.Fatalf("Verifiers(store): %v", err)
		}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err != nil {
			t.Fatalf("imported config root refused: %v", err)
		}
		return store, cfg, root, stmt
	}
	rebuildRefuses := func(t *testing.T, store *truststore.DAOStore, cfg *config.AttestationConfig, root *x509.Certificate, stmt *attestation.AttestationStatement) {
		t.Helper()
		verifiers, err := cfg.Verifiers(store)
		if err != nil {
			t.Fatalf("rebuild Verifiers(store): %v", err)
		}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err == nil {
			t.Fatal("a removed config root anchors again after a rebuild")
		}
		if _, _, err := store.Get(ctx, truststore.Fingerprint(root)); err == nil {
			t.Fatal("the rebuild imported a removed config root again")
		}
	}

	t.Run("import, remove, rebuild", func(t *testing.T) {
		store, cfg, root, stmt := setup(t, "removed-config-tpm-root")
		if err := store.Delete(ctx, truststore.Fingerprint(root)); err != nil {
			t.Fatalf("remove: %v", err)
		}
		rebuildRefuses(t, store, cfg, root, stmt)
		rebuildRefuses(t, store, cfg, root, stmt)
	})

	t.Run("quarantine, remove, rebuild", func(t *testing.T) {
		store, cfg, root, stmt := setup(t, "quarantined-removed-tpm-root")
		if _, err := store.SetPurpose(ctx, truststore.Fingerprint(root), truststore.PurposeSynced); err != nil {
			t.Fatalf("quarantine: %v", err)
		}
		if err := store.Delete(ctx, truststore.Fingerprint(root)); err != nil {
			t.Fatalf("remove: %v", err)
		}
		rebuildRefuses(t, store, cfg, root, stmt)
	})

	t.Run("operator adds a removed config root back", func(t *testing.T) {
		store, cfg, root, stmt := setup(t, "readded-config-tpm-root")
		if err := store.Delete(ctx, truststore.Fingerprint(root)); err != nil {
			t.Fatalf("remove: %v", err)
		}
		if err := store.Add(ctx, root, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}); err != nil {
			t.Fatalf("re-add: %v", err)
		}
		verifiers, err := cfg.Verifiers(store)
		if err != nil {
			t.Fatalf("rebuild Verifiers(store): %v", err)
		}
		if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err != nil {
			t.Fatalf("a root the operator added back is refused: %v", err)
		}
		if err := store.Delete(ctx, truststore.Fingerprint(root)); err != nil {
			t.Fatalf("remove again: %v", err)
		}
		rebuildRefuses(t, store, cfg, root, stmt)
	})
}

// TestAttestationConfigVerifiers_OperatorRootAlsoInConfigStaysRemoved proves
// a root an operator imported before the config listed it is still a config
// root: removing it (directly, or after a quarantine) survives a verifier
// rebuild, which would otherwise import it from the config file again.
func TestAttestationConfigVerifiers_OperatorRootAlsoInConfigStaysRemoved(t *testing.T) {
	ctx := context.Background()
	for _, quarantineFirst := range []bool{false, true} {
		name := "remove"
		if quarantineFirst {
			name = "quarantine, remove"
		}
		t.Run(name, func(t *testing.T) {
			store, err := compose.BuildTrustRootStore(daotestutil.NewGuardedMemoryDAOFactory(t))
			if err != nil {
				t.Fatalf("BuildTrustRootStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			root, leaf := issuedChain(t, "operator-and-config-tpm-root")
			if err := store.Add(ctx, root, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer, Source: "operator"}); err != nil {
				t.Fatalf("operator import: %v", err)
			}
			cfg := &config.AttestationConfig{
				Formats: map[string]*truststore.Config{"tpm2": {ExternalRootPaths: []string{writeRootPEM(t, root)}}},
			}
			stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, root}}
			verifiers, err := cfg.Verifiers(store)
			if err != nil {
				t.Fatalf("Verifiers(store): %v", err)
			}
			if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err != nil {
				t.Fatalf("operator root refused: %v", err)
			}
			fp := truststore.Fingerprint(root)
			if quarantineFirst {
				if _, err := store.SetPurpose(ctx, fp, truststore.PurposeSynced); err != nil {
					t.Fatalf("quarantine: %v", err)
				}
			}
			if err := store.Delete(ctx, fp); err != nil {
				t.Fatalf("remove: %v", err)
			}
			for i := 0; i < 2; i++ {
				verifiers, err = cfg.Verifiers(store)
				if err != nil {
					t.Fatalf("rebuild Verifiers(store): %v", err)
				}
				if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err == nil {
					t.Fatal("a removed root anchors again after a rebuild")
				}
				if _, _, err := store.Get(ctx, fp); err == nil {
					t.Fatal("the rebuild imported a removed root again")
				}
			}
		})
	}
}

// TestAttestationConfigVerifiers_FormatsWithoutAStorePurposeKeepConfigAnchors
// proves the chain formats the docs/trust-roots/api.md taxonomy names no
// purpose for (yubikey-piv, apple-appattest, dice) anchor on their configured
// roots only: the store does not widen them (SPEC row 2185 scope).
func TestAttestationConfigVerifiers_FormatsWithoutAStorePurposeKeepConfigAnchors(t *testing.T) {
	ctx := context.Background()
	for _, format := range []string{"yubikey-piv", "apple-appattest"} {
		t.Run(format, func(t *testing.T) {
			store, err := compose.BuildTrustRootStore(daotestutil.NewGuardedMemoryDAOFactory(t))
			if err != nil {
				t.Fatalf("BuildTrustRootStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			configRoot, configLeaf := issuedChain(t, format+"-config-root")
			storeRoot, storeLeaf := issuedChain(t, format+"-store-root")
			if err := store.Add(ctx, storeRoot, &truststore.AddCertificateOptions{Purpose: truststore.PurposeGeneral, Source: "operator"}); err != nil {
				t.Fatalf("import store root: %v", err)
			}
			cfg := &config.AttestationConfig{
				Formats: map[string]*truststore.Config{format: {ExternalRootPaths: []string{writeRootPEM(t, configRoot)}}},
			}
			verifiers, err := cfg.Verifiers(store)
			if err != nil {
				t.Fatalf("Verifiers(store): %v", err)
			}
			configStmt := &attestation.AttestationStatement{Format: format, CertificateChain: []*x509.Certificate{configLeaf, configRoot}}
			if err := verifiers[format].VerifyChainAnchored(configStmt, nil); err != nil {
				t.Fatalf("the config root does not anchor %s: %v", format, err)
			}
			storeStmt := &attestation.AttestationStatement{Format: format, CertificateChain: []*x509.Certificate{storeLeaf, storeRoot}}
			if err := verifiers[format].VerifyChainAnchored(storeStmt, nil); err == nil {
				t.Fatalf("a store root anchored %s, which has no store purpose", format)
			}
		})
	}
}
