package config_test

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
)

func newReviewStore(t *testing.T) *truststore.DAOStore {
	t.Helper()
	store, err := compose.BuildTrustRootStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	if err != nil {
		t.Fatalf("BuildTrustRootStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// readOnlyLister exposes a store's purpose pool and nothing else, as a
// FileStore, BackendStore or read-only wrapper does.
type readOnlyLister struct{ store *truststore.DAOStore }

func (r readOnlyLister) CertificatesByPurpose(p truststore.CertPurpose) ([]*x509.Certificate, error) {
	return r.store.CertificatesByPurpose(p)
}

// A read-only store view still anchors through the live pool: the config
// root keeps no permanent copy, so the store's quarantine takes effect.
func TestAttestationConfigVerifiers_ReadOnlyStoreQuarantineTakesEffect(t *testing.T) {
	ctx := context.Background()
	store := newReviewStore(t)
	root, leaf := issuedChain(t, "read-only-tpm-root")
	if err := store.Add(ctx, root, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}); err != nil {
		t.Fatalf("store.Add: %v", err)
	}
	cfg := &config.AttestationConfig{
		Formats: map[string]*truststore.Config{"tpm2": {ExternalRootPaths: []string{writeRootPEM(t, root)}}},
	}
	verifiers, err := cfg.Verifiers(readOnlyLister{store: store})
	if err != nil {
		t.Fatalf("Verifiers: %v", err)
	}
	stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, root}}
	if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err != nil {
		t.Fatalf("chain refused before quarantine: %v", err)
	}
	if _, err := store.SetPurpose(ctx, truststore.Fingerprint(root), truststore.PurposeSynced); err != nil {
		t.Fatalf("quarantine: %v", err)
	}
	if err := verifiers["tpm2"].VerifyChainAnchored(stmt, nil); err == nil {
		t.Fatal("a root quarantined in a read-only store view still verifies through its config copy")
	}
}

// A custom Android-prefixed format keeps its own pool: its root never
// reaches the production android-key-attestation anchors.
func TestAttestationConfigVerifiers_CustomFormatCannotSeedAndroid(t *testing.T) {
	store := newReviewStore(t)
	custom, customLeaf := issuedChain(t, "android-test-root")
	cfg := &config.AttestationConfig{
		Formats: map[string]*truststore.Config{
			"android-test":            {ExternalRootPaths: []string{writeRootPEM(t, custom)}},
			"android-key-attestation": {},
		},
	}
	verifiers, err := cfg.Verifiers(store)
	if err != nil {
		t.Fatalf("Verifiers: %v", err)
	}
	anchors, err := store.Anchors(context.Background(), truststore.PurposeAndroidHardware)
	if err != nil {
		t.Fatalf("Anchors: %v", err)
	}
	if len(anchors) != 0 {
		t.Fatalf("the custom format seeded %d production Android anchors", len(anchors))
	}
	stmt := &attestation.AttestationStatement{Format: "android-key-attestation", CertificateChain: []*x509.Certificate{customLeaf, custom}}
	if err := verifiers["android-key-attestation"].VerifyChainAnchored(stmt, nil); err == nil {
		t.Fatal("the production Android format accepted a chain to the custom format's root")
	}
	customStmt := &attestation.AttestationStatement{Format: "android-test", CertificateChain: []*x509.Certificate{customLeaf, custom}}
	if err := verifiers["android-test"].VerifyChainAnchored(customStmt, nil); err != nil {
		t.Fatalf("the custom format refused its own root: %v", err)
	}
}

// A configuration that fails to load writes nothing to the shared store,
// whichever format the map yields first.
func TestAttestationConfigVerifiers_RejectedConfigPublishesNoRoots(t *testing.T) {
	store := newReviewStore(t)
	root, _ := issuedChain(t, "rejected-config-root")
	cfg := &config.AttestationConfig{
		Formats: map[string]*truststore.Config{
			"tpm2":        {ExternalRootPaths: []string{writeRootPEM(t, root)}},
			"yubikey-piv": {ExternalRootPaths: []string{filepath.Join(t.TempDir(), "missing.pem")}},
		},
	}
	for range 4 {
		if _, err := cfg.Verifiers(store); err == nil {
			t.Fatal("Verifiers accepted a format whose roots do not load")
		}
	}
	_, metas, err := store.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(metas) != 0 {
		t.Fatalf("a rejected configuration published %d roots", len(metas))
	}
}

// A format with no static roots starts over a store that holds its
// roots, and an empty pool starts too and fills on the first import.
func TestAttestationConfigVerifiers_FormatRootsFromStoreOnly(t *testing.T) {
	ctx := context.Background()
	store := newReviewStore(t)
	cfg := &config.AttestationConfig{Formats: map[string]*truststore.Config{"tpm2": {}}}

	verifiers, err := cfg.Verifiers(store)
	if err != nil {
		t.Fatalf("Verifiers over an empty store: %v", err)
	}
	v := verifiers["tpm2"]
	if !v.StoreBacked() || v.TrustAnchorCount() != 0 {
		t.Fatalf("store-backed=%v anchors=%d, want a store-backed empty pool", v.StoreBacked(), v.TrustAnchorCount())
	}
	root, leaf := issuedChain(t, "store-only-tpm-root")
	stmt := &attestation.AttestationStatement{Format: "tpm2", CertificateChain: []*x509.Certificate{leaf, root}}
	if err := v.VerifyChainAnchored(stmt, nil); err == nil {
		t.Fatal("an empty pool accepted a chain")
	}
	if err := store.Add(ctx, root, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}); err != nil {
		t.Fatalf("store.Add: %v", err)
	}
	if err := v.VerifyChainAnchored(stmt, nil); err != nil {
		t.Fatalf("the first import did not fill the pool: %v", err)
	}

	// A restart over the provisioned store starts with its roots.
	verifiers, err = cfg.Verifiers(store)
	if err != nil {
		t.Fatalf("Verifiers over a provisioned store: %v", err)
	}
	if verifiers["tpm2"].TrustAnchorCount() != 1 {
		t.Fatalf("anchors=%d, want the store's root", verifiers["tpm2"].TrustAnchorCount())
	}

	// Without a store the static-root requirement stands.
	if _, err := cfg.Verifiers(nil); err == nil {
		t.Fatal("a format with no roots and no store was accepted")
	}
}

// A format listed without a trust store block is a configuration error
// even when a live store is supplied: only an explicit (possibly empty)
// trust store block opts a format into store-only roots.
func TestAttestationConfigVerifiers_MissingTrustStoreRejectedWithLiveStore(t *testing.T) {
	store := newReviewStore(t)
	cfg := &config.AttestationConfig{Formats: map[string]*truststore.Config{"tpm2": nil}}

	if _, err := cfg.Verifiers(store); !errors.Is(err, config.ErrAttestationTrustStoreMissing) {
		t.Fatalf("Verifiers with a nil trust store block: err = %v, want ErrAttestationTrustStoreMissing", err)
	}
}
