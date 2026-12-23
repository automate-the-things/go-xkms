package ca

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// Review findings of #3339 at f3f3576e on the offline root (go-xkms#3061).

// A read-only request (the CA certificate, the bundle, a verification, a
// revocation lookup) neither issues a descendant nor creates a key.
func TestOfflineRoot3339_ReadOnlyNeverProvisions(t *testing.T) {
	ctx := context.Background()

	readOnly := map[string]func(*CA) error{
		"CACertificate": func(c *CA) error { _, err := c.CACertificate(); return err },
		"CABundle":      func(c *CA) error { _, err := c.CABundle(); return err },
		"IsRevoked":     func(c *CA) error { _, err := c.IsRevoked(big.NewInt(1)); return err },
		"Verify": func(c *CA) error {
			_, err := c.Verify(f3339Leaf(t))
			return err
		},
	}
	for name, call := range readOnly {
		t.Run(name+" issues no descendant", func(t *testing.T) {
			f := newPolicyFixture(t)
			var nodeB *CA
			completePolicyHierarchyWith(t, f, true, func() {
				nodeB = f.newCA(t)
				require.ErrorIs(t, nodeB.Load(ctx), ErrAwaitingIssuedCA)
			})
			require.Error(t, call(nodeB))
			assert.False(t, nodeB.IsInitialized())
			_, err := f.stores.certs.GetCertificate(offlineIssuingCN)
			require.Error(t, err, "a read-only request stored no certificate")
		})
	}

}

// f3339Leaf is a certificate the CA did not issue, for Verify.
func f3339Leaf(t *testing.T) *x509.Certificate {
	t.Helper()
	other := newOfflineRoot(t, "Unrelated Root")
	return other.cert
}

// With an offline root, another identity marked as root is refused when
// the CA is built: it would otherwise be flattened to and served instead.
func TestOfflineRoot3339_SecondRootIdentityRefused(t *testing.T) {
	for _, selected := range []int{1, 2} {
		f := newOfflineRootFixture(t)
		other := f.config.Identity[1]
		other.Subject.CommonName = "Second Root"
		other.IsRoot = true
		f.config.Identity = append(f.config.Identity, other)
		f.config.SelectedCA = len(f.config.Identity) - 1
		if selected == 2 {
			f.config.SelectedCA = 1
		}
		swBackend, err := software.NewBackend(&software.Config{KeyStorage: f.stores.keys})
		require.NoError(t, err)
		backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
		require.NoError(t, err)
		_, err = NewFromMultiIdentityConfig(&MultiIdentityParams{
			Config:           f.config,
			KeyStore:         backend,
			BackendForStore:  singleBackendFactory(backend),
			RevocationStore:  f.revocations,
			CertStore:        f.stores.certs,
			UnloggedIssuance: true,
		})
		require.ErrorIs(t, err, ErrInvalidConfig)
		assert.Contains(t, err.Error(), "Second Root")
	}
}

// An imported CA certificate carrying a critical extension the import does
// not check is refused.
func TestOfflineRoot3339_ImportRefusesUnhandledCriticalExtension(t *testing.T) {
	ctx := context.Background()
	edits := map[string]func(*x509.Certificate){
		"unknown": func(c *x509.Certificate) {
			c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
				Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{0x05, 0x00},
			})
		},
		"name constraints": func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical = true
			c.PermittedDNSDomains = []string{"example.com"}
		},
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			f := newOfflineRootFixture(t)
			ca, requests := f.initWaiting(t)
			_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], edit))
			require.ErrorIs(t, err, ErrIssuedCARefused)
			_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
			require.Error(t, err)
		})
	}
}

// Completing an earlier import (its certificate held by the claim) writes
// the audit record first: a failed write stores nothing.
func TestOfflineRoot3339_ClaimRecoveryAuditsBeforeStoring(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)

	certs := ca.certStore
	ca.certStore = &failingCertStore{CertStore: certs, failStore: assert.AnError}
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.ErrorIs(t, err, assert.AnError)
	ca.certStore = certs

	auditErr := errors.New("audit sink down")
	ca.auditLogger = &failingAuditLoggerCA{Err: auditErr}
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.ErrorIs(t, err, auditErr)
	_, err = certs.GetCertificate(offlineIssuingCN)
	require.Error(t, err, "nothing is stored after a failed audit write")
}

// cnFailingAudit fails the audit write of one identity.
type cnFailingAudit struct {
	failingAuditLoggerCA
	cn string
}

func (a *cnFailingAudit) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if ev.Attributes["resource_id"] == a.cn {
		return a.Err
	}
	return nil
}

// A descendant whose audit write failed after its claim was placed is not
// stored by the retry either while the audit write still fails.
func TestOfflineRoot3339_DescendantRetryAuditsBeforeStoring(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	ca, requests := f.initWaiting(t)
	auditErr := errors.New("audit sink down")
	ca.auditLogger = &cnFailingAudit{failingAuditLoggerCA: failingAuditLoggerCA{Err: auditErr}, cn: offlineIssuingCN}

	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, signPolicy(t, f, requests))
	require.ErrorIs(t, err, auditErr)
	_, err = f.revocations.Get(ctx, offlineImportKey(offlineIssuingCN))
	require.NoError(t, err, "the descendant's claim was placed before its audit write")

	nodeB := f.newCA(t)
	nodeB.auditLogger = &cnFailingAudit{failingAuditLoggerCA: failingAuditLoggerCA{Err: auditErr}, cn: offlineIssuingCN}
	require.ErrorIs(t, nodeB.Load(ctx), auditErr)
	assert.False(t, nodeB.IsInitialized())
	_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
	require.Error(t, err, "nothing is stored after a failed audit write")
}

// A stored issuing certificate outside its validity window leaves the CA
// not ready: it waits for the renewal, which the import API accepts
// (#3413).
func TestOfflineRoot3339_ExpiredIssuerIsNotReady(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	notAfter := time.Now().Add(2 * time.Second)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.NotAfter = notAfter
	}))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())
	time.Sleep(time.Until(notAfter) + 1500*time.Millisecond)

	nodeB := f.newCA(t)
	err = nodeB.Load(ctx)
	require.ErrorIs(t, err, ErrAwaitingIssuedCA)
	assert.False(t, nodeB.IsInitialized())
	_, err = nodeB.CACertificate()
	require.Error(t, err)
	assert.Contains(t, offlineRequests(t, nodeB), offlineIssuingCN, "the expired issuer's renewal is requested")

	renewed := f.root.sign(t, requests[offlineIssuingCN], nil)
	cn, err := nodeB.ImportIssuedCA(ctx, renewed)
	require.NoError(t, err)
	assert.Equal(t, offlineIssuingCN, cn)
	require.True(t, nodeB.IsInitialized())
	active, err := nodeB.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), active.Raw)
}
