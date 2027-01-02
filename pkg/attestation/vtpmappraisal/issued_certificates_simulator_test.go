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

//go:build tpm_simulator

package vtpmappraisal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	xkmstpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/tpm2test"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// errNoHostResult is oneHostResult's answer for any other host or tenant.
var errNoHostResult = errors.New("test: no result for this host")

// vmTPMState is the fixed key that encrypts the state of the VM's TPM.
type vmTPMState struct{}

func (vmTPMState) StateKey(string) ([]byte, error) {
	return bytes.Repeat([]byte{0x5a}, vtpm.StateKeySize), nil
}

// openVMTPM starts and provisions the VM's TPM: a swtpm of its own, since
// the in-process simulator, which is the host's TPM here, is one per
// process.
func openVMTPM(t *testing.T) xkmstpm2.TrustedPlatformModule {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// A Unix socket path is limited to about 108 bytes, which t.TempDir()
	// can exceed.
	runDir, err := os.MkdirTemp("", "vmtpm")
	if err != nil {
		t.Fatalf("socket directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(runDir); err != nil {
			t.Errorf("removing the socket directory: %v", err)
		}
	})
	manager, err := vtpm.NewManager(vtpm.Config{StateDir: t.TempDir(), RunDir: runDir, Logger: logger}, vmTPMState{})
	if err != nil {
		t.Fatalf("vTPM manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("stopping the VM's TPM: %v", err)
		}
	})
	if err := manager.Start(context.Background(), testTenant); err != nil {
		t.Fatalf("start the VM's TPM: %v", err)
	}
	conn, err := manager.Transport(testTenant)
	if err != nil {
		t.Fatalf("connect to the VM's TPM: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("closing the connection to the VM's TPM: %v", err)
		}
	})
	factory, err := store.NewMemoryStorageFactory(logger)
	if err != nil {
		t.Fatalf("NewMemoryStorageFactory: %v", err)
	}
	t.Cleanup(func() {
		if err := factory.Close(); err != nil {
			t.Errorf("closing the storage factory: %v", err)
		}
	})
	config := xkmstpm2.DefaultConfig
	config.UseSimulator = false // the transport is supplied explicitly
	config.Device = ""
	tpm, err := xkmstpm2.NewTPM2(&xkmstpm2.Params{
		Config:    &config,
		Logger:    logger,
		Backend:   factory.KeyBackend(),
		CertStore: store.NewMemoryCertStore(logger),
		Transport: conn,
	})
	if tpm != nil {
		t.Cleanup(func() {
			if err := tpm.Close(); err != nil {
				t.Errorf("closing the VM's TPM: %v", err)
			}
		})
	}
	if errors.Is(err, xkmstpm2.ErrNotInitialized) {
		err = tpm.Provision(nil)
	}
	if err != nil {
		t.Fatalf("provisioning the VM's TPM: %v", err)
	}
	if err := tpm2test.EnrollPlatformSRK(tpm, &config); err != nil {
		t.Fatalf("EnrollPlatformSRK: %v", err)
	}
	return tpm
}

// oneHostResult holds the affirming boot result of one host in one tenant.
type oneHostResult struct {
	tenant string
	digest [sha256.Size]byte
}

func (h oneHostResult) HostResult(_ context.Context, tenantID string, hostEKDigest [sha256.Size]byte) (*results.Result, error) {
	if tenantID != h.tenant || hostEKDigest != h.digest {
		return nil, errNoHostResult
	}
	now := time.Now()
	return &results.Result{
		ID:          "host-boot-1",
		Tenant:      h.tenant,
		IssuedAt:    now.Add(-time.Second).Unix(),
		ExpiresAt:   now.Add(time.Hour).Unix(),
		AppraisedAt: now.Add(-time.Second),
		Layer:       results.LayerBoot,
		Class:       results.ClassTPM2,
		Status:      results.TierAffirming,
		TrustVector: results.TrustVector{Hardware: results.ValueAffirming, Executables: results.ValueAffirming},
	}, nil
}

// newIssuingCA is an initialized in-memory CA: a root, its issuing
// intermediate and its endorsement intermediate.
func newIssuingCA(t *testing.T) *ca.CA {
	t.Helper()
	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	if err != nil {
		t.Fatalf("software backend: %v", err)
	}
	backend, err := xkms.New(&xkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	if err != nil {
		t.Fatalf("key store: %v", err)
	}
	certs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatalf("certificate store: %v", err)
	}
	cfg := ca.DefaultMultiIdentityCAConfigWithIntermediate()
	for i := range cfg.Identity {
		cfg.Identity[i].Keys[0].KeyType = "CA"
	}
	trusted, err := ca.NewHierarchicalCA(&ca.MultiIdentityParams{
		Config:           cfg,
		KeyStore:         backend,
		CertStore:        certs,
		RevocationStore:  storage.NewMemory(),
		BackendForStore:  func(string, types.StoreType) (xkms.Backend, error) { return backend, nil },
		UnloggedIssuance: true,
	})
	if err != nil {
		t.Fatalf("NewHierarchicalCA: %v", err)
	}
	if err := trusted.Init(context.Background()); err != nil {
		t.Fatalf("initialize the CA: %v", err)
	}
	authority, ok := trusted.(*ca.CA)
	if !ok {
		t.Fatalf("NewHierarchicalCA returned %T", trusted)
	}
	return authority
}

// answerChallenge answers a credential challenge made for tpm's EK and its
// activation key.
func answerChallenge(t *testing.T, tpm xkmstpm2.TrustedPlatformModule, key *xkmstpm2.ActivationKey, blob, encryptedSecret []byte) []byte {
	t.Helper()
	secret, err := tpm.AnswerCredentialChallenge(key, &xkmstpm2.CredentialChallenge{CredentialBlob: blob, EncryptedSecret: encryptedSecret})
	if err != nil {
		t.Fatalf("answer the credential challenge: %v", err)
	}
	return secret
}

// issueVirtualEK runs the CA's vTPM EK issuance: the host TPM and the vTPM
// each answer their credential challenge.
func issueVirtualEK(t *testing.T, authority *ca.CA, host, vmTPM xkmstpm2.TrustedPlatformModule, hostEK crypto.PublicKey) *x509.Certificate {
	t.Helper()
	ctx := context.Background()
	digest, err := evidence.HostEKDigest(hostEK)
	if err != nil {
		t.Fatalf("host EK digest: %v", err)
	}
	issuer, err := authority.NewVTPMEKIssuer(ca.VTPMEKIssuerConfig{
		HostResults:  oneHostResult{tenant: testTenant, digest: digest},
		MaxResultAge: time.Minute,
		Now:          time.Now,
	})
	if err != nil {
		t.Fatalf("NewVTPMEKIssuer: %v", err)
	}
	ekPub, err := vmTPM.EKRSA()
	if err != nil {
		t.Fatalf("vTPM EKRSA: %v", err)
	}
	hostKey, err := host.CreateActivationKey()
	if err != nil {
		t.Fatalf("host CreateActivationKey: %v", err)
	}
	vtpmKey, err := vmTPM.CreateActivationKey()
	if err != nil {
		t.Fatalf("vTPM CreateActivationKey: %v", err)
	}
	ch, err := issuer.Begin(ctx, &ca.VTPMEKRequest{
		TenantID:                testTenant,
		VMID:                    testVMID,
		HostEKPublic:            hostEK,
		HostActivationKeyPublic: tpm2.Marshal(&hostKey.Public),
		EKPublic:                ekPub,
		ActivationKeyPublic:     tpm2.Marshal(&vtpmKey.Public),
		TPMManufacturer:         "id:00001014",
		TPMModel:                "swtpm",
		TPMVersion:              "id:20191023",
		TPMSpecLevel:            0,
		TPMSpecRevision:         164,
	})
	if err != nil {
		t.Fatalf("begin the vTPM EK issuance: %v", err)
	}
	secret := answerChallenge(t, vmTPM, vtpmKey, ch.CredentialBlob, ch.EncryptedSecret)
	hostSecret := answerChallenge(t, host, hostKey, ch.HostCredentialBlob, ch.HostEncryptedSecret)
	cert, err := issuer.Complete(ctx, ch.ChallengeID, secret, hostSecret, testTenant)
	if err != nil {
		t.Fatalf("complete the vTPM EK issuance: %v", err)
	}
	return cert
}

// issueVirtualAK certifies the vTPM's attestation key through the CA's AK
// activation against ek.
func issueVirtualAK(t *testing.T, authority *ca.CA, vmTPM xkmstpm2.TrustedPlatformModule, ek *x509.Certificate) *x509.Certificate {
	t.Helper()
	ctx := context.Background()
	attrs, err := vmTPM.IAKAttributes()
	if err != nil {
		t.Fatalf("vTPM IAKAttributes: %v", err)
	}
	ch, err := authority.BeginAKActivation(ctx, &ca.CertificateRequest{TenantID: testTenant}, tpm2.Marshal(attrs.TPMAttributes.Public), ek.Raw)
	if err != nil {
		t.Fatalf("BeginAKActivation: %v", err)
	}
	secret, err := vmTPM.ActivateCredential(ch.CredentialBlob, ch.EncryptedSecret)
	if err != nil {
		t.Fatalf("ActivateCredential: %v", err)
	}
	cert, err := authority.CompleteAKActivation(ctx, ch.ActivationID, secret, testTenant)
	if err != nil {
		t.Fatalf("CompleteAKActivation: %v", err)
	}
	return cert
}

// endorse puts the certificate certPEM as an endorsement of the test tenant.
func (w *world) endorse(name string, kind appraisal.EndorsementKind, certPEM []byte) {
	w.t.Helper()
	if _, err := w.quotes.PutEndorsement(w.ctx, testTenant, &appraisal.PutEndorsementRequest{Name: name, Kind: kind, CertificatePEM: certPEM}); err != nil {
		w.t.Fatalf("endorse %s: %v", name, err)
	}
}

// referenceValues puts the register values pcrs as the test tenant's
// reference values name, signed by an endorsed signer of its own.
func (w *world) referenceValues(name string, pcrs map[int][]byte) {
	w.t.Helper()
	signers := newAuthority(w.t, name+" signers", nil)
	w.endorse(name+"-signers", appraisal.EndorsementReferenceSigner, signers.CertificatePEM())
	cert, key, err := appraisaltest.SignerUnder(signers)
	if err != nil {
		w.t.Fatalf("signer: %v", err)
	}
	values := make(map[uint32][]byte, len(pcrs))
	for i, v := range pcrs {
		values[uint32(i)] = v
	}
	corim, err := appraisaltest.SignCoRIM(values, key, []*x509.Certificate{cert})
	if err != nil {
		w.t.Fatalf("sign CoRIM: %v", err)
	}
	if _, err := w.quotes.PutReferenceValues(w.ctx, testTenant, &appraisal.PutReferenceValuesRequest{Name: name, SignedCoRIM: corim}); err != nil {
		w.t.Fatalf("reference values: %v", err)
	}
}

// The whole path with nothing issued by hand for the vTPM: a host TPM and a
// VM's TPM, the EK certificate from the CA's vTPM EK issuer, the AK
// certificate from its AK activation, the VM's quote and the host's binding
// quote. The appraisal affirms.
func TestAppraise_SimulatorIssuedCertificatesAffirm(t *testing.T) {
	host, vmTPM := openSimulatorTPM(t), openVMTPM(t)
	authority := newIssuingCA(t)
	w := newWorld(t)

	// The host, as its manufacturer and its own enrolment leave it.
	hostEK, err := host.EKRSA()
	if err != nil {
		t.Fatalf("host EKRSA: %v", err)
	}
	hostIAK, err := host.IAK()
	if err != nil {
		t.Fatalf("host IAK: %v", err)
	}
	w.ev.HostEKCertificate = ekCert(t, w.manufacturer, hostEK, "host endorsement key", false)
	w.hostAK = &appraisaltest.AttestationKey{Certificate: akCert(t, w.akCA, hostIAK, w.ev.HostEKCertificate, false)}
	w.ev.HostAKCertificate = w.hostAK.Certificate
	own := simulatorQuote(t, host, bytes.Repeat([]byte{0x3c}, 32))
	parsed, err := evidence.ParseQuote(own.Attest)
	if err != nil {
		t.Fatalf("parse the host's own quote: %v", err)
	}
	w.recordClock = appraisal.QuoteClock{
		ResetCount:   parsed.Clock.ResetCount,
		RestartCount: parsed.Clock.RestartCount,
		Clock:        parsed.Clock.Clock,
	}

	// The vTPM, certified by the CA alone.
	w.ev.VTPMEKCertificate = issueVirtualEK(t, authority, host, vmTPM, hostEK)
	w.ev.VTPMAKCertificate = issueVirtualAK(t, authority, vmTPM, w.ev.VTPMEKCertificate)
	endorsement, err := authority.EndorsementIssuerCertificate()
	if err != nil {
		t.Fatalf("EndorsementIssuerCertificate: %v", err)
	}
	issuing, err := authority.CACertificate()
	if err != nil {
		t.Fatalf("CACertificate: %v", err)
	}
	root, err := authority.TrustedRoot()
	if err != nil {
		t.Fatalf("TrustedRoot: %v", err)
	}
	w.ev.VTPMEKChain = []*x509.Certificate{endorsement}
	w.ev.VTPMAKChain = []*x509.Certificate{issuing}
	w.app.EndorsementIntermediate = endorsement
	w.app.Generations = generations{w.vmRef(testVMID, hostEK): 3}
	w.endorse("issuing-ca", appraisal.EndorsementAKRoot, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))

	// The two quotes over the verifier's nonce.
	vtpmIAK, err := vmTPM.IAK()
	if err != nil {
		t.Fatalf("vTPM IAK: %v", err)
	}
	w.ev.Quote = simulatorQuote(t, vmTPM, w.ev.Nonce)
	w.ev.Binding = simulatorQuote(t, host, w.bindingQualifying(w.ev.Nonce, vtpmIAK))
	w.ev.ReferenceValues = "simulator-golden"
	w.referenceValues(w.ev.ReferenceValues, w.ev.Quote.PCRs)

	// The certificates are newer than the world.
	w.now = time.Now().UTC().Truncate(time.Second)

	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if r.Status != results.TierAffirming || r.HostResult != results.TierAffirming {
		t.Fatalf("status %q host.result %q, want affirming", r.Status, r.HostResult)
	}
	if r.VMID != testVMID {
		t.Fatalf("the result is of VM %q, want %q", r.VMID, testVMID)
	}
	if r.HostSubject != appraisal.AttestationSubject(w.hostAK.Certificate.Raw) {
		t.Fatalf("the result is not linked to the host's result: %+v", r)
	}
}
