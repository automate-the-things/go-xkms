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

package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	offlineRootCN    = "Offline Root CA"
	offlineIssuingCN = "Offline Issuing CA"
	offlineEKCN      = "Offline TPM Endorsement CA"
)

// offlineRoot is the root key and certificate an offline signing
// ceremony holds; the node under test only ever sees the certificate.
type offlineRoot struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	file string
}

func newOfflineRoot(t *testing.T, cn string) *offlineRoot {
	t.Helper()
	return newEditedOfflineRoot(t, cn, nil)
}

// newEditedOfflineRoot is newOfflineRoot after edit adjusts the template.
func newEditedOfflineRoot(t *testing.T, cn string, edit func(*x509.Certificate)) *offlineRoot {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return &offlineRoot{key: key, cert: cert, file: file}
}

// sign is the offline ceremony: it signs the request as a CA certificate
// with path length 0, after edit adjusts the template.
func (r *offlineRoot) sign(t *testing.T, csrPEM []byte, edit func(*x509.Certificate)) []byte {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if csr.Subject.CommonName == offlineEKCN {
		template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{OIDTCGKpEKCertificate}
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, r.cert, csr.PublicKey, r.key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func offlineRootConfig(rootFile string) *MultiIdentityCAConfig {
	config := DefaultMultiIdentityCAConfigWithIntermediate()
	config.Identity[0].Subject = Subject{CommonName: offlineRootCN}
	config.Identity[0].Keys = nil
	config.Identity[0].CertificateFile = rootFile
	config.Identity[1].Subject.CommonName = offlineIssuingCN
	config.Identity[2].Subject.CommonName = offlineEKCN
	return config
}

// offlineRootFixture is the replicated state the nodes of one deployment
// share: the key, certificate and revocation stores.
type offlineRootFixture struct {
	stores      *pinnedRootStores
	revocations storage.Backend
	root        *offlineRoot
	config      *MultiIdentityCAConfig
}

func newOfflineRootFixture(t *testing.T) *offlineRootFixture {
	t.Helper()
	root := newOfflineRoot(t, offlineRootCN)
	return &offlineRootFixture{
		stores:      newPinnedRootStores(t),
		revocations: storage.NewMemory(),
		root:        root,
		config:      offlineRootConfig(root.file),
	}
}

// newCA builds a CA over the fixture's stores, as a restart would.
func (f *offlineRootFixture) newCA(t *testing.T) *CA {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: f.stores.keys})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	config := *f.config
	config.Identity = append([]Identity(nil), f.config.Identity...)
	iface, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:           &config,
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  f.revocations,
		CertStore:        f.stores.certs,
		UnloggedIssuance: true,
	})
	require.NoError(t, err)
	instance, ok := iface.(*CA)
	require.True(t, ok)
	return instance
}

// initWaiting runs Init and returns the CA in its waiting state with the
// signing requests it made, by common name.
func (f *offlineRootFixture) initWaiting(t *testing.T) (*CA, map[string][]byte) {
	t.Helper()
	ca := f.newCA(t)
	require.ErrorIs(t, ca.Init(context.Background()), ErrAwaitingIssuedCA)
	return ca, offlineRequests(t, ca)
}

func offlineRequests(t *testing.T, ca *CA) map[string][]byte {
	t.Helper()
	requests, err := ca.OfflineSigningRequests(context.Background())
	require.NoError(t, err)
	byCN := make(map[string][]byte, len(requests))
	for _, r := range requests {
		byCN[r.CommonName] = r.CSR
	}
	return byCN
}

// awaitingIssued lists what ca reads as still awaited.
func awaitingIssued(t *testing.T, ca *CA) []string {
	t.Helper()
	awaiting, err := ca.AwaitingIssuedCA(context.Background())
	require.NoError(t, err)
	return awaiting
}

func csrPublicKey(t *testing.T, csrPEM []byte) crypto.PublicKey {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	return csr.PublicKey
}

// A node holding only the root certificate makes one signing request per
// child of the root, waits across a restart, and after one import of the
// signed certificates is a working CA whose leaves chain to the offline root.
func TestOfflineRoot_RequestsThenImport(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)

	assert.False(t, ca.IsInitialized())
	assert.ElementsMatch(t, []string{offlineIssuingCN, offlineEKCN}, awaitingIssued(t, ca))
	require.Len(t, requests, 2)
	stored, err := f.stores.certs.GetCertificate(offlineRootCN)
	require.NoError(t, err)
	assert.Equal(t, f.root.cert.Raw, stored.Raw, "Init stores the offline root certificate as given")

	// A restart while waiting is the same state, with the same keys.
	restarted := f.newCA(t)
	require.ErrorIs(t, restarted.Load(ctx), ErrAwaitingIssuedCA)
	again := offlineRequests(t, restarted)
	for cn, csr := range requests {
		assert.True(t, csrPublicKey(t, csr).(*ecdsa.PublicKey).Equal(csrPublicKey(t, again[cn])), cn)
	}

	cn, err := restarted.ImportIssuedCA(ctx, f.root.sign(t, again[offlineIssuingCN], nil))
	require.NoError(t, err)
	assert.Equal(t, offlineIssuingCN, cn)
	assert.False(t, restarted.IsInitialized(), "the endorsement intermediate is still awaited")
	assert.Equal(t, []string{offlineEKCN}, awaitingIssued(t, restarted))
	_, err = restarted.ImportIssuedCA(ctx, f.root.sign(t, again[offlineEKCN], nil))
	require.NoError(t, err)
	require.True(t, restarted.IsInitialized())
	assert.Empty(t, awaitingIssued(t, restarted))

	issued, err := restarted.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "leaf.example.com"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"leaf.example.com"}},
		Valid:    30,
	})
	require.NoError(t, err)
	issuing, err := f.stores.certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(f.root.cert)
	intermediates.AddCert(issuing)
	_, err = issued.Certificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
	require.NoError(t, err, "a leaf chains to the offline root")

	// The finished CA loads on the next start without the root key.
	require.NoError(t, f.newCA(t).Load(ctx))
}

func TestOfflineRoot_ImportRefusals(t *testing.T) {
	ctx := context.Background()
	other := newOfflineRoot(t, offlineRootCN)
	strangerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	strangerCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: offlineIssuingCN},
	}, strangerKey)
	require.NoError(t, err)
	strangerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: strangerCSR})

	cases := []struct {
		name string
		cert func(f *offlineRootFixture, csr []byte) []byte
	}{
		{"other key", func(f *offlineRootFixture, _ []byte) []byte {
			return f.root.sign(t, strangerPEM, nil)
		}},
		{"other root", func(_ *offlineRootFixture, csr []byte) []byte {
			return other.sign(t, csr, nil)
		}},
		{"not a CA", func(f *offlineRootFixture, csr []byte) []byte {
			return f.root.sign(t, csr, func(c *x509.Certificate) {
				c.IsCA, c.MaxPathLenZero, c.KeyUsage = false, false, x509.KeyUsageDigitalSignature
			})
		}},
		{"path length too long", func(f *offlineRootFixture, csr []byte) []byte {
			return f.root.sign(t, csr, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 2, false })
		}},
		{"path length absent where 0 is configured", func(f *offlineRootFixture, csr []byte) []byte {
			return f.root.sign(t, csr, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false })
		}},
		{"no CRL signing", func(f *offlineRootFixture, csr []byte) []byte {
			return f.root.sign(t, csr, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign })
		}},
		{"expired", func(f *offlineRootFixture, csr []byte) []byte {
			return f.root.sign(t, csr, func(c *x509.Certificate) {
				c.NotBefore, c.NotAfter = time.Now().AddDate(-2, 0, 0), time.Now().AddDate(-1, 0, 0)
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newOfflineRootFixture(t)
			ca, requests := f.initWaiting(t)
			_, err := ca.ImportIssuedCA(ctx, tc.cert(f, requests[offlineIssuingCN]))
			require.ErrorIs(t, err, ErrIssuedCARefused)
			assert.ElementsMatch(t, []string{offlineIssuingCN, offlineEKCN}, awaitingIssued(t, ca))
			_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
			require.Error(t, err, "a refused certificate is never stored")
		})
	}
}

func TestOfflineRoot_IssuanceRefusedWhileWaiting(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, _ := f.initWaiting(t)

	_, err := ca.IssueCertificate(ctx, &CertificateRequest{
		Subject: Subject{CommonName: "leaf.example.com"},
		Valid:   30,
	})
	require.ErrorIs(t, err, ErrAwaitingIssuedCA)
	require.ErrorIs(t, err, ErrNotInitialized)
	_, err = ca.CACertificate()
	require.ErrorIs(t, err, ErrAwaitingIssuedCA)

	// A CA with a root key on the node has no requests to give.
	plain, err := NewFromMultiIdentityConfig(newPinnedHierarchyParams(t, newPinnedRootStores(t), ""))
	require.NoError(t, err)
	require.NoError(t, plain.Init(ctx))
	_, err = plain.(*CA).OfflineSigningRequests(ctx)
	require.ErrorIs(t, err, ErrNotOfflineRoot)
	_, err = plain.(*CA).ImportIssuedCA(ctx, f.root.sign(t, offlineRequests(t, ca)[offlineIssuingCN], nil))
	require.ErrorIs(t, err, ErrNotOfflineRoot)
}

// The TPM endorsement intermediate is a child of the offline root too: it
// gets its own request and is imported only as an EK-only CA at path
// length 0.
func TestOfflineRoot_EndorsementIntermediate(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	require.Contains(t, requests, offlineEKCN)

	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], func(c *x509.Certificate) {
		c.UnknownExtKeyUsage = nil
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused)
	require.ErrorIs(t, err, ErrEndorsementIssuerInvalid)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused, "an EK intermediate may serve EK certificates only")
	require.ErrorIs(t, err, ErrEndorsementIssuerInvalid)
	_, err = f.stores.certs.GetCertificate(offlineEKCN)
	require.Error(t, err, "a refused certificate is never stored")

	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())

	endorsement, err := ca.EndorsementIssuerCertificate()
	require.NoError(t, err)
	assert.Equal(t, offlineEKCN, endorsement.Subject.CommonName)
	require.NoError(t, endorsement.CheckSignatureFrom(f.root.cert))
}

// The path length of every issuer is checked against the configured
// hierarchy: an issuer with a CA configured below it needs a path length
// of at least 1, an absent constraint is unlimited (never read as 0), and a
// certificate without a subject key identifier is refused.
func TestOfflineRoot_IssuerChecksFollowTheHierarchy(t *testing.T) {
	ctx := context.Background()
	assert.Equal(t, map[string]int{"root": 2, "policy": 1},
		issuerDepths(map[string]string{"policy": "root", "issuing": "policy", "ek": "root"}))

	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	csr := requests[offlineIssuingCN]
	pub := csrPublicKey(t, csr)
	identity := ca.identityByCN(offlineIssuingCN)
	parse := func(data []byte) *x509.Certificate {
		block, _ := pem.Decode(data)
		require.NotNil(t, block)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		return cert
	}

	zero := parse(f.root.sign(t, csr, nil))
	require.NoError(t, checkIssuedCA(identity, 0, f.root.cert, zero, pub))
	err := checkIssuedCA(identity, 1, f.root.cert, zero, pub)
	require.ErrorIs(t, err, ErrIssuedCARefused, "path length 0 leaves no room for a CA below")
	assert.Contains(t, err.Error(), "shorter")

	unbounded := *identity
	unbounded.MaxPathLength, unbounded.MaxPathLengthZero = 0, false
	absent := parse(f.root.sign(t, csr, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }))
	require.NoError(t, checkIssuedCA(&unbounded, 1, f.root.cert, absent, pub), "absent is unlimited, not 0")
	require.ErrorIs(t, checkIssuedCA(&unbounded, 1, f.root.cert, zero, pub), ErrIssuedCARefused, "a stated 0 is 0")

	noSKI := *zero
	noSKI.SubjectKeyId = nil
	err = checkIssuedCA(identity, 0, f.root.cert, &noSKI, pub)
	require.ErrorIs(t, err, ErrIssuedCARefused)
	assert.Contains(t, err.Error(), "subject key identifier")
	require.ErrorIs(t, ca.Load(ctx), ErrAwaitingIssuedCA, "checking stores nothing")
	assert.ElementsMatch(t, []string{offlineIssuingCN, offlineEKCN}, awaitingIssued(t, ca))
}

// A root certificate whose stated path length 0 leaves no room for the
// children configured below it is refused before anything is stored.
func TestOfflineRoot_RootPathLengthTooShort(t *testing.T) {
	f := newOfflineRootFixture(t)
	f.root = newEditedOfflineRoot(t, offlineRootCN, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 0, true })
	f.config = offlineRootConfig(f.root.file)
	err := f.newCA(t).Init(context.Background())
	require.ErrorIs(t, err, ErrOfflineRootCertificate)
	assert.Contains(t, err.Error(), "shorter")
	_, err = f.stores.certs.GetCertificate(offlineRootCN)
	require.Error(t, err, "a refused root is never stored")
}

// With a policy CA between the offline root and the selected issuer, the
// chain served to clients carries the issuer and the policy CA, and a leaf
// verifies to the root with only what the CA serves.
func TestOfflineRoot_ServedChainHoldsEveryAncestor(t *testing.T) {
	ctx := context.Background()
	const policyCN = "Offline Policy CA"
	f := newOfflineRootFixture(t)
	f.root = newEditedOfflineRoot(t, offlineRootCN, func(c *x509.Certificate) { c.MaxPathLen = 2 })
	f.config = offlineRootConfig(f.root.file)
	f.config.Identity[0].MaxPathLength = 2
	policy := f.config.Identity[1]
	policy.Subject.CommonName = policyCN
	policy.MaxPathLength, policy.MaxPathLengthZero = 1, false
	identities := []Identity{f.config.Identity[0], policy}
	f.config.Identity = append(identities, f.config.Identity[1:]...)
	f.config.SelectedCA = 2
	require.NoError(t, f.config.Validate())

	ca, requests := f.initWaiting(t)
	require.ElementsMatch(t, []string{policyCN, offlineEKCN}, awaitingIssued(t, ca))
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[policyCN], func(c *x509.Certificate) {
		c.MaxPathLen, c.MaxPathLenZero = 1, false
	}))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())

	for _, node := range []struct {
		name, leaf string
		served     *CA
	}{{"importing node", "leaf.example.com", ca}, {"restarted node", "leaf2.example.com", f.newCA(t)}} {
		served, leaf := node.served, node.leaf
		t.Run(node.name, func(t *testing.T) {
			if !served.IsInitialized() {
				require.NoError(t, served.Load(ctx))
			}
			bundle, err := served.CABundle()
			require.NoError(t, err)
			certs, err := served.ParseBundle(bundle)
			require.NoError(t, err)
			var names []string
			for _, c := range certs {
				names = append(names, c.Subject.CommonName)
			}
			assert.Equal(t, []string{offlineIssuingCN, policyCN, offlineRootCN}, names)

			issued, err := served.IssueCertificate(ctx, &CertificateRequest{
				TenantID: testTenant,
				Subject:  Subject{CommonName: leaf},
				SANS:     &SubjectAlternativeNames{DNS: []string{leaf}},
				Valid:    30,
			})
			require.NoError(t, err)
			intermediates, err := served.TrustedIntermediateCertPool(issued.Certificate)
			require.NoError(t, err)
			roots := x509.NewCertPool()
			roots.AddCert(f.root.cert)
			_, err = issued.Certificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
			require.NoError(t, err, "the served intermediates reach the root")
		})
	}
}

// Every read of the waiting state opens the waiting children's keys, and an
// import compares each waiting child's key: each of those lookups releases
// the key passwords it allocated, so repeated loads, listings and refused
// imports over a password-protected waiting hierarchy leave the process
// allocator's locked bytes where they started. Not parallel: it measures
// the process-wide allocator.
func TestOfflineRoot_KeyPasswordsAreReleased(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	for i := 1; i < len(f.config.Identity); i++ {
		f.config.Identity[i] = passwordProtectedIdentity(t, f.config.Identity[i], "offline-child-password")
	}
	ca, requests := f.initWaiting(t)
	refused := f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign })

	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)
	exercise := func() {
		require.ErrorIs(t, f.newCA(t).Load(ctx), ErrAwaitingIssuedCA)
		awaitingIssued(t, ca)
		offlineRequests(t, ca)
		_, err := ca.ImportIssuedCA(ctx, refused)
		require.ErrorIs(t, err, ErrIssuedCARefused)
	}
	exercise() // warm up lazily created state

	before := alloc.InUse()
	const n = 20
	for i := 0; i < n; i++ {
		exercise()
	}
	after := alloc.InUse()
	require.LessOrEqual(t, after, before,
		"%d rounds over a waiting hierarchy grew locked bytes from %d to %d", n, before, after)
}

// Each signing request asks for the key usages an imported child must
// carry: certificate and CRL signing, as a critical extension, so the
// offline root's operator signs what the import accepts.
func TestOfflineRoot_RequestsAskForCAKeyUsage(t *testing.T) {
	f := newOfflineRootFixture(t)
	_, requests := f.initWaiting(t)
	require.Len(t, requests, 2)
	for cn, csrPEM := range requests {
		block, _ := pem.Decode(csrPEM)
		require.NotNil(t, block, cn)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		require.NoError(t, err, cn)
		var usage *pkix.Extension
		for i := range csr.Extensions {
			if csr.Extensions[i].Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) {
				usage = &csr.Extensions[i]
			}
		}
		require.NotNil(t, usage, "%q requests no key usage", cn)
		assert.True(t, usage.Critical, cn)
		var bits asn1.BitString
		_, err = asn1.Unmarshal(usage.Value, &bits)
		require.NoError(t, err, cn)
		assert.Equal(t, 1, bits.At(5), "%q: keyCertSign", cn)
		assert.Equal(t, 1, bits.At(6), "%q: cRLSign", cn)
		assert.Equal(t, 0, bits.At(0), "%q: no digitalSignature", cn)
	}
}

func TestOfflineRoot_ConfigValidation(t *testing.T) {
	config := offlineRootConfig("/root.pem")
	require.NoError(t, config.Validate())

	withKeys := offlineRootConfig("/root.pem")
	withKeys.Identity[0].Keys = DefaultKeyConfig()
	require.ErrorIs(t, withKeys.Validate(), ErrInvalidConfig)

	rootSelected := offlineRootConfig("/root.pem")
	rootSelected.SelectedCA = 0
	require.ErrorIs(t, rootSelected.Validate(), ErrInvalidConfig)

	onIntermediate := DefaultMultiIdentityCAConfigWithIntermediate()
	onIntermediate.Identity[1].CertificateFile = "/x.pem"
	require.ErrorIs(t, onIntermediate.Validate(), ErrInvalidConfig)
}

// A pin set beside an offline root refuses a certificate file whose key is
// another one.
func TestOfflineRoot_PinRefusesAnotherRootCertificate(t *testing.T) {
	f := newOfflineRootFixture(t)
	f.config.ExpectedRootSPKI = otherKeyPin(t)
	err := f.newCA(t).Init(context.Background())
	var mismatch *RootMismatchError
	require.ErrorAs(t, err, &mismatch)
	_, err = f.stores.certs.GetCertificate(offlineRootCN)
	require.Error(t, err, "nothing is stored")
}

// The state of the hierarchy is the stored one, not a node's memory: a
// second node that loaded while both children waited sees the import the
// first node made, lists only what is still awaited, and refuses another
// certificate for the identity already imported.
func TestOfflineRoot_SecondNodeReadsTheStoredState(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	nodeA, requests := f.initWaiting(t)
	nodeB := f.newCA(t)
	require.ErrorIs(t, nodeB.Load(ctx), ErrAwaitingIssuedCA)

	_, err := nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)
	stored, err := f.stores.certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)

	assert.Equal(t, []string{offlineEKCN}, awaitingIssued(t, nodeB))
	listed, err := nodeB.OfflineSigningRequests(ctx)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, offlineEKCN, listed[0].CommonName)

	_, err = nodeB.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.ErrorIs(t, err, ErrIssuedCARefused, "the identity is no longer awaited")
	again, err := f.stores.certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)
	assert.Equal(t, stored.Raw, again.Raw, "the imported certificate is never replaced")

	_, err = nodeB.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	assert.True(t, nodeB.IsInitialized())
	assert.Empty(t, awaitingIssued(t, nodeA), "node A reads the stored state too")
}

// An import is conditional on the identity still being awaited in the
// store. A node that claimed an identity and stopped before its
// certificate was stored leaves the identity awaited, but only for that
// certificate: another certificate is refused, and the claimed one, still
// acceptable, is stored then (#3400); a retry with it succeeds.
func TestOfflineRoot_ImportIsClaimedOnce(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	first := f.root.sign(t, requests[offlineIssuingCN], nil)
	block, _ := pem.Decode(first)
	require.NotNil(t, block)
	claimed, err := f.revocations.PutIfAbsent(ctx, offlineImportKey(offlineIssuingCN), block.Bytes)
	require.NoError(t, err)
	require.True(t, claimed)

	assert.ElementsMatch(t, []string{offlineIssuingCN, offlineEKCN}, awaitingIssued(t, ca))
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.ErrorIs(t, err, ErrIssuedCARefused, "another certificate holds the claim")
	stored, err := f.stores.certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)
	assert.Equal(t, block.Bytes, stored.Raw, "the claimed certificate is stored")

	cn, err := ca.ImportIssuedCA(ctx, first)
	require.NoError(t, err, "the claimed certificate completes the import")
	assert.Equal(t, offlineIssuingCN, cn)
	assert.Equal(t, []string{offlineEKCN}, awaitingIssued(t, ca))
}

// A failed activation leaves no in-process state behind: when the store
// write of the import fails, the identity is still awaited and a retry
// with the same certificate completes it.
func TestOfflineRoot_RetryAfterAFailedStore(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	issued := f.root.sign(t, requests[offlineIssuingCN], nil)

	certs := ca.certStore
	ca.certStore = &failingCertStore{CertStore: certs, failStore: assert.AnError}
	_, err := ca.ImportIssuedCA(ctx, issued)
	require.ErrorIs(t, err, assert.AnError)
	ca.certStore = certs

	assert.ElementsMatch(t, []string{offlineIssuingCN, offlineEKCN}, awaitingIssued(t, ca))
	_, err = ca.ImportIssuedCA(ctx, issued)
	require.NoError(t, err)
	assert.Equal(t, []string{offlineEKCN}, awaitingIssued(t, ca))
}

// The stored hierarchy belongs to the root whose key signed it: a node
// configured with another root under the same name is refused on load,
// before anything below the root is read, keyed or created.
func TestOfflineRoot_LoadRefusesAnotherRoot(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	_, requests := f.initWaiting(t)

	other := newOfflineRoot(t, offlineRootCN)
	f.config = offlineRootConfig(other.file)
	ca := f.newCA(t)
	err := ca.Load(ctx)
	require.ErrorIs(t, err, ErrOfflineRootCertificate)
	assert.NotErrorIs(t, err, ErrAwaitingIssuedCA)
	_, err = ca.OfflineSigningRequests(ctx)
	require.Error(t, err, "a refused load leaves nothing to list")

	// The configured root again loads the same waiting hierarchy.
	f.config = offlineRootConfig(f.root.file)
	again := f.newCA(t)
	require.ErrorIs(t, again.Load(ctx), ErrAwaitingIssuedCA)
	listed := offlineRequests(t, again)
	for cn, csr := range requests {
		assert.True(t, csrPublicKey(t, csr).(*ecdsa.PublicKey).Equal(csrPublicKey(t, listed[cn])), cn)
	}
}

// Load looks up an imported child's certificate before its key: a child
// whose certificate is stored but whose key is gone is a partly stored CA,
// and no new key is generated for it (one would never match the
// certificate the offline root signed).
func TestOfflineRoot_LoadNeverKeysAnImportedChild(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)

	f.stores.keys = storage.NewMemory()
	err = f.newCA(t).Load(ctx)
	require.ErrorIs(t, err, ErrCAIncomplete)
	assert.NotErrorIs(t, err, ErrIssuedCARefused)
	keys, err := f.stores.keys.List(ctx, "")
	require.NoError(t, err)
	assert.Empty(t, keys, "no key is generated for an identity that has a certificate")
}

// TestCA_Load_OfflineRootEmptyStoreIsNotFound: an offline root has no key
// here to look up, so the first Load over an empty store reports
// ErrCertificateNotFound, the failure start-up answers with Init
// (go-xkms#3264).
func TestCA_Load_OfflineRootEmptyStoreIsNotFound(t *testing.T) {
	err := newOfflineRootFixture(t).newCA(t).Load(context.Background())
	require.ErrorIs(t, err, ErrCertificateNotFound)
	require.NotErrorIs(t, err, ErrCAIncomplete)
}
