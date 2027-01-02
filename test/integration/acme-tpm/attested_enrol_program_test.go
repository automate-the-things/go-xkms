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

//go:build integration && tpm2

package tpm_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log/slog"
	"maps"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	acmestorage "github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	acmesdk "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// attestedEnrolSuite is an in-process ACME server for a device that has no
// manufacturer's EK certificate: its CA signs EK certificates with a TPM
// endorsement intermediate and trusts its own root for them at enroll-01.
// The suite's docker xkmsd trusts the swtpm test EK root alone.
type attestedEnrolSuite struct {
	URL string
	// TLSRootPEM is the server's own certificate, the trust of the client.
	TLSRootPEM []byte
	// Root is the root of every certificate the server issues.
	Root      *x509.Certificate
	Approvals *endorsement.ApprovalStore
	Storage   acmestorage.TenantAwareFactory
}

// enrolTenant is the tenant of the suite's device. It waives the hardware
// evidence of endorse-01, which a software TPM has not.
const enrolTenant = "attested-enrol"

// attestedEnrolConfig is what of a server's configuration the enrolment
// depends on.
type attestedEnrolConfig struct {
	CA            *ca.MultiIdentityCAConfig
	CAAIdentities []string
	EABOptional   bool
	Challenges    config.ACMEChallengesConfig
}

// suiteEnrolConfig has a CA hierarchy with a TPM endorsement intermediate and
// its own root as the EK trust anchor. endorse-01 needs an admin's approval
// and does not ask for an external account binding.
func suiteEnrolConfig(t *testing.T) attestedEnrolConfig {
	t.Helper()
	const rootCN = "Attested Enrol Root CA"
	subject := func(cn string) ca.Subject {
		return ca.Subject{CommonName: cn, Organization: "Test Organization", Country: "US"}
	}
	key := func() []*types.KeyConfig {
		return []*types.KeyConfig{{
			KeyAlgorithm:       types.AlgorithmECDSA,
			Hash:               types.HashSHA256,
			SignatureAlgorithm: types.SigECDSAWithSHA256,
			StoreType:          types.StoreSoftware,
			ECCConfig:          &types.ECCConfig{Curve: types.CurveP256},
			KeyType:            "CA",
		}}
	}
	return attestedEnrolConfig{
		CA: &ca.MultiIdentityCAConfig{
			Identity: []ca.Identity{
				{Subject: subject(rootCN), Valid: ca.DefaultRootValidityYears, Keys: key(), IsRoot: true, MaxPathLength: 1},
				{Subject: subject("Attested Enrol Intermediate CA"), Valid: ca.DefaultIntermediateValidityYears, Keys: key(), ParentCA: rootCN},
				{
					Subject: subject("Attested Enrol Endorsement CA"), Valid: ca.DefaultIntermediateValidityYears, Keys: key(),
					ParentCA: rootCN, Purpose: ca.IdentityPurposeTPMEndorsement, MaxPathLengthZero: true,
				},
			},
			SelectedCA:          1,
			DefaultValidityDays: ca.DefaultCertValidityDays,
			TCGConfig: &ca.TCGConfig{
				TrustAnchors: &truststore.Config{ExternalRootPaths: []string{filepath.Join(t.TempDir(), "ek-root.pem")}},
			},
		},
		CAAIdentities: []string{"acme.test.example.com"},
		EABOptional:   true,
		Challenges:    config.ACMEChallengesConfig{Endorse01: true, Enroll01: true, AllowPrivateTargets: true},
	}
}

// boardEnrolConfig is the configuration of the board: the shipped one with
// the sections of test/e2e/imx95-acme.yaml in it, as that file asks. The
// files are read as they are; only the directory of the trust anchor files is
// another, because this process is not in the board's working directory.
func boardEnrolConfig(t *testing.T) attestedEnrolConfig {
	t.Helper()
	merged := map[string]any{}
	for _, path := range []string{
		filepath.Join("..", "..", "..", "configs", "xkmsd.yaml"),
		filepath.Join("..", "..", "e2e", "imx95-acme.yaml"),
	} {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		sections := map[string]any{}
		require.NoError(t, yaml.Unmarshal(data, &sections), path)
		maps.Copy(merged, sections)
	}
	data, err := yaml.Marshal(merged)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "xkmsd.yaml")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	cfg, err := config.Load(path)
	require.NoError(t, err)

	if tcg := cfg.CA.TCGConfig; tcg != nil && tcg.TrustAnchors != nil {
		dir := t.TempDir()
		for i, anchor := range tcg.TrustAnchors.ExternalRootPaths {
			tcg.TrustAnchors.ExternalRootPaths[i] = filepath.Join(dir, filepath.Base(anchor))
		}
	}
	return attestedEnrolConfig{
		CA:            cfg.CA,
		CAAIdentities: cfg.ACME.CAAIdentities,
		EABOptional:   !cfg.ACME.EndorseEABIsRequired(),
		Challenges:    cfg.ACME.Challenges,
	}
}

// newEndorsingCA starts the CA of cfg and returns it with its root, which it
// saves in the EK trust anchor files cfg names, as an operator does.
func newEndorsingCA(t *testing.T, cfg *ca.MultiIdentityCAConfig) (ca.TCGCA, *x509.Certificate) {
	t.Helper()
	xkmssdk.ServiceReset()
	keys, err := xkmssdk.NewMemoryBackend()
	require.NoError(t, err)
	certs, err := xkmssdk.NewMemoryBackend()
	require.NoError(t, err)
	// The keys live in this test's memory only, so they carry no password.
	provider, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
		KeyStorage:         keys,
		AllowPlaintextKeys: true,
	})
	require.NoError(t, err)
	backend, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{Backend: provider, CertStorage: certs})
	require.NoError(t, err)
	require.NoError(t, xkmssdk.ServiceInitialize(&xkmssdk.ServiceConfig{
		Backends:       map[string]xkmssdk.ServiceBackend{"software": backend},
		DefaultBackend: "software",
	}))
	t.Cleanup(func() { _ = xkmssdk.ServiceClose() })
	certStore, err := xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)

	issuing, err := ca.NewHierarchicalCA(&ca.MultiIdentityParams{
		Config:           cfg,
		KeyStore:         backend,
		CertStore:        certStore,
		BackendForStore:  func(string, types.StoreType) (xkms.Backend, error) { return backend, nil },
		RevocationStore:  xkmsstorage.NewMemory(),
		UnloggedIssuance: true,
		ObjectStore:      qrdbstorage.NewMemoryStorage(),
	})
	require.NoError(t, err)
	require.NoError(t, issuing.Init(context.Background()))
	bundle, err := issuing.CABundle()
	require.NoError(t, err)
	var rootDER []byte // the last certificate of the bundle
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		rootDER = block.Bytes
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	require.Equal(t, cfg.RootIdentity().Subject.CommonName, rootCert.Subject.CommonName)
	// The root exists only once the CA does. The CA reads its anchors at each
	// EK certificate check.
	if cfg.TCGConfig != nil && cfg.TCGConfig.TrustAnchors != nil {
		for _, anchor := range cfg.TCGConfig.TrustAnchors.ExternalRootPaths {
			require.NoError(t, os.WriteFile(anchor, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCert.Raw}), 0o600))
		}
	}

	tcgCA, ok := issuing.(ca.TCGCA)
	require.True(t, ok, "the issuing CA must implement ca.TCGCA")
	return tcgCA, rootCert
}

// newAttestedEnrolSuite starts the server with cfg.
func newAttestedEnrolSuite(t *testing.T, cfg attestedEnrolConfig) *attestedEnrolSuite {
	t.Helper()
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	storageFactory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	tenants, err := storageFactory.TenantDAO()
	require.NoError(t, err)
	require.NoError(t, tenants.Save(context.Background(), &entities.Tenant{
		ID:       enrolTenant,
		Name:     enrolTenant,
		Status:   entities.TenantStatusActive,
		Settings: &entities.TenantSettings{WaiveEndorseEvidence: true},
	}))
	approvals, err := endorsement.NewApprovalStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	issuing, root := newEndorsingCA(t, cfg.CA)

	srv := httptest.NewUnstartedServer(nil)
	baseURL := "https://" + srv.Listener.Addr().String()
	challengeClient := acmesdk.NewACMEChallengeClient(acmesdk.ACMEChallengeClientConfig{
		AllowPrivateTargets: cfg.Challenges.AllowPrivateTargets, // the device answers on loopback
	})
	svc, err := handlers.NewRestService(&handlers.Params{
		AllowLoopbackIdentifier: true,
		AttestingVerifiers:      acmesdk.ACMEAttestingVerifiers(challengeClient, cfg.Challenges.Enroll01, cfg.Challenges.Endorse01, nil, nil),
		BaseRESTURI:             baseURL,
		CA:                      issuing,
		CAAIdentities:           cfg.CAAIdentities,
		ChallengeMap:            make(map[string]common.ChallengeVerifierFunc),
		EndorseEABOptional:      cfg.EABOptional,
		EndorsementApprovals:    approvals,
		Logger:                  slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelError})),
		StorageFactory:          storageFactory,
		TermsOfService:          baseURL + "/tos",
	})
	require.NoError(t, err)
	srv.Config.Handler = (&cliDeviceConfigSuite{}).router(svc)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &attestedEnrolSuite{
		URL:        baseURL,
		TLSRootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}),
		Root:       root,
		Approvals:  approvals,
		Storage:    storageFactory,
	}
}

// readPEMFile returns the certificates or the public key blocks of a file the
// program wrote.
func readPEMFile(t *testing.T, path, blockType string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var ders [][]byte
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		require.Equal(t, blockType, block.Type, path)
		ders = append(ders, block.Bytes)
	}
	require.NotEmpty(t, ders, "%s holds no %s", path, blockType)
	return ders
}

// requireIssuedFor checks that the certificate NAME.crt in work chains to
// root alone, through the certificates of chainFile, and certifies the TPM's
// key NAME.pub.
func requireIssuedFor(t *testing.T, work, name, chainFile string, root *x509.Certificate) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(readPEMFile(t, filepath.Join(work, name+".crt"), "CERTIFICATE")[0])
	require.NoError(t, err)
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, der := range readPEMFile(t, filepath.Join(work, chainFile), "CERTIFICATE") {
		c, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		intermediates.AddCert(c)
	}
	_, err = cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	require.NoError(t, err, "%s.crt must chain to the server's root", name)
	certified, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	require.NoError(t, err)
	require.Equal(t, readPEMFile(t, filepath.Join(work, name+".pub"), "PUBLIC KEY")[0], certified,
		"%s.crt must certify the TPM's key", name)
	return cert
}

// The persistent handles of the program's keys.
const (
	enrolEKHandle     = tpm2.TPMHandle(0x81010001)
	enrolSRKHandle    = tpm2.TPMHandle(0x81000001)
	enrolIAKHandle    = tpm2.TPMHandle(0x81020001)
	enrolIDevIDHandle = tpm2.TPMHandle(0x81010003)
)

// onSwtpm runs fn on the suite's swtpm. The swtpm serves one connection at a
// time, so it is closed before the program opens its own.
func onSwtpm(t *testing.T, fn func(transport.TPM)) {
	t.Helper()
	conn := NewSwtpmConnection(t, "attested-enrol")
	defer func() { require.NoError(t, conn.conn.Close()) }()
	fn(conn.transport)
}

// handleName returns the name of the key at handle, nil when it is free.
func handleName(t *testing.T, tpm transport.TPM, handle tpm2.TPMHandle) []byte {
	t.Helper()
	public, err := tpm2.ReadPublic{ObjectHandle: handle}.Execute(tpm)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nil
	}
	require.NoError(t, err)
	return public.Name.Buffer
}

func freeHandle(t *testing.T, tpm transport.TPM, handle tpm2.TPMHandle) {
	t.Helper()
	name := handleName(t, tpm, handle)
	if name == nil {
		return
	}
	_, err := tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: handle, Name: tpm2.TPM2BName{Buffer: name}},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
}

// occupyHandle stores at handle a storage key of the owner hierarchy, which
// is none of the program's, and returns its name.
func occupyHandle(t *testing.T, tpm transport.TPM, handle tpm2.TPMHandle) []byte {
	t.Helper()
	freeHandle(t, tpm, handle)
	key, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.FlushContext{FlushHandle: key.ObjectHandle}.Execute(tpm)
	require.NoError(t, err)
	return key.Name.Buffer
}

// replaceByOwnKey stores at handle, in place of the key there, a primary key
// of the same public template but for a random unique field. The TPM derives
// the same primary key from the same template each time, so a key the program
// makes again has its old name; this one has a name no program run gives.
func replaceByOwnKey(t *testing.T, tpm transport.TPM, hierarchy, handle tpm2.TPMHandle) {
	t.Helper()
	read, err := tpm2.ReadPublic{ObjectHandle: handle}.Execute(tpm)
	require.NoError(t, err)
	template, err := read.OutPublic.Contents()
	require.NoError(t, err)
	require.Equal(t, tpm2.TPMAlgRSA, template.Type, "the key at 0x%x", uint32(handle))
	rsa, err := template.Parameters.RSADetail()
	require.NoError(t, err)
	unique := make([]byte, rsa.KeyBits/8)
	_, err = rand.Read(unique)
	require.NoError(t, err)
	template.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: unique})

	key, err := tpm2.CreatePrimary{PrimaryHandle: hierarchy, InPublic: tpm2.New2B(*template)}.Execute(tpm)
	require.NoError(t, err)
	require.NotEqual(t, read.Name.Buffer, key.Name.Buffer)
	freeHandle(t, tpm, handle)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
		PersistentHandle: handle,
	}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.FlushContext{FlushHandle: key.ObjectHandle}.Execute(tpm)
	require.NoError(t, err)
}

// startWithoutDeviceKeys frees the IAK and IDevID handles, which other tests
// of the suite fill with keys of their own, now and when the test ends.
func startWithoutDeviceKeys(t *testing.T) {
	t.Helper()
	free := func() {
		onSwtpm(t, func(tpm transport.TPM) {
			freeHandle(t, tpm, enrolIAKHandle)
			freeHandle(t, tpm, enrolIDevIDHandle)
		})
	}
	free()
	t.Cleanup(free)
}

// buildAttestedEnrol returns the path of the built program.
func buildAttestedEnrol(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "attestedenrol")
	require.NoError(t, xkmsdtest.Build(filepath.Join("..", "..", ".."), "", bin, "./test/e2e/attestedenrol"))
	return bin
}

// runWithoutServer runs steps that end before they call an ACME server.
func runWithoutServer(t *testing.T, bin, work string, steps ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, append([]string{
		"-tpm", swtpmCommandAddress(), "-work", work, "-mac", cliDeviceConfigMAC,
		"-directory", "https://127.0.0.1:1/directory", "-ca", filepath.Join(work, "no-ca.pem"),
		"-identifier", "127.0.0.1", "-timeout", "1m",
	}, steps...)...).CombinedOutput()
	return string(out), err
}

// TestAttestedEnrolProgram_RefusesAnotherKeysHandle verifies that a key that
// is not the program's stays where it is: the step that needs its handle
// fails and names the handle.
func TestAttestedEnrolProgram_RefusesAnotherKeysHandle(t *testing.T) {
	RequireSwtpm(t)
	bin := buildAttestedEnrol(t)
	for _, tc := range []struct {
		name, step, text string
		handle           tpm2.TPMHandle
	}{
		{"IDevID", "enroll", "handle 0x81010003", enrolIDevIDHandle},
		{"IAK", "request", "handle 0x81020001", enrolIAKHandle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startWithoutDeviceKeys(t)
			var before, after []byte
			onSwtpm(t, func(tpm transport.TPM) { before = occupyHandle(t, tpm, tc.handle) })

			out, err := runWithoutServer(t, bin, t.TempDir(), tc.step)
			require.Error(t, err, out)
			require.Contains(t, out, tc.text)
			require.Contains(t, out, "holds another key")

			onSwtpm(t, func(tpm transport.TPM) { after = handleName(t, tpm, tc.handle) })
			require.Equal(t, before, after, "the other key must stay at its handle")
		})
	}
}

// TestAttestedEnrolProgram_CreatesOnlyMissingKeys verifies that each of the
// EK, SRK and IAK is looked for on its own: the one that is gone comes back,
// and the others are the keys they were. Those are keys the program cannot
// derive (replaceByOwnKey), so one it makes again has another name.
func TestAttestedEnrolProgram_CreatesOnlyMissingKeys(t *testing.T) {
	RequireSwtpm(t)
	bin := buildAttestedEnrol(t)
	startWithoutDeviceKeys(t)
	handles := []tpm2.TPMHandle{enrolEKHandle, enrolSRKHandle, enrolIAKHandle}
	names := func() (all [][]byte) {
		onSwtpm(t, func(tpm transport.TPM) {
			for _, handle := range handles {
				all = append(all, handleName(t, tpm, handle))
			}
		})
		return all
	}
	out, err := runWithoutServer(t, bin, t.TempDir(), "request")
	require.NoError(t, err, out)
	first := names()
	for i, name := range first {
		require.NotNil(t, name, "the first run made no key at 0x%x", uint32(handles[i]))
	}
	t.Cleanup(func() {
		// Other tests use the TPM too: it gets the program's keys back.
		onSwtpm(t, func(tpm transport.TPM) {
			for _, handle := range handles {
				freeHandle(t, tpm, handle)
			}
		})
		out, err := runWithoutServer(t, bin, t.TempDir(), "request")
		require.NoError(t, err, out)
		require.Equal(t, first, names(), "the TPM must hold the keys it began with")
	})
	hierarchies := []tpm2.TPMHandle{tpm2.TPMRHEndorsement, tpm2.TPMRHOwner, tpm2.TPMRHEndorsement}
	onSwtpm(t, func(tpm transport.TPM) {
		for i, handle := range handles {
			replaceByOwnKey(t, tpm, hierarchies[i], handle)
		}
	})
	for i, missing := range handles {
		before := names()
		onSwtpm(t, func(tpm transport.TPM) { freeHandle(t, tpm, missing) })
		out, err := runWithoutServer(t, bin, t.TempDir(), "request")
		require.NoError(t, err, "without the key at 0x%x: %s", uint32(missing), out)
		after := names()
		require.NotNil(t, after[i], "the key at 0x%x was not made again", uint32(missing))
		for j := range handles {
			if j != i {
				require.Equal(t, before[j], after[j], "the key at 0x%x was made again", uint32(handles[j]))
			}
		}
		onSwtpm(t, func(tpm transport.TPM) { replaceByOwnKey(t, tpm, hierarchies[i], missing) })
	}
}

// program returns the function that runs steps of the program on the suite's
// swtpm against this server, with its files in work and args before the steps.
func (s *attestedEnrolSuite) program(t *testing.T, bin, work string, args ...string) func(steps ...string) (string, string, error) {
	t.Helper()
	caFile := filepath.Join(t.TempDir(), "tls-root.pem")
	require.NoError(t, os.WriteFile(caFile, s.TLSRootPEM, 0o600))
	common := append([]string{
		"-tpm", swtpmCommandAddress(), "-work", work,
		"-directory", s.URL + "/acme/directory", "-ca", caFile,
		"-identifier", "127.0.0.1", "-listen", "127.0.0.1", "-port", cliEnroll01Port,
		"-mac", cliDeviceConfigMAC, "-timeout", "2m",
	}, args...)
	return func(steps ...string) (string, string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, append(slices.Clone(common), steps...)...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
}

// newBindingKey returns the HMAC key of the device's external account binding,
// and the program's arguments that name the binding. The binding puts the
// device's account in enrolTenant.
func newBindingKey(t *testing.T) (string, []string) {
	t.Helper()
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)
	encodedKey := base64.RawURLEncoding.EncodeToString(macKey)
	keyFile := filepath.Join(t.TempDir(), "eab.key")
	require.NoError(t, os.WriteFile(keyFile, []byte(encodedKey+"\n"), 0o600))
	return encodedKey, []string{"-eab-kid", enrolBindingID(), "-eab-key-file", keyFile}
}

func enrolBindingID() string { return entities.TenantBindingKeyID(enrolTenant, "tpm") }

// bind stores the external account binding of the TPM whose endorsement key
// the program wrote in work.
func (s *attestedEnrolSuite) bind(t *testing.T, work, encodedKey string) {
	t.Helper()
	ekHash := sha256.Sum256(readPEMFile(t, filepath.Join(work, "ek.pub"), "PUBLIC KEY")[0])
	tenant, err := s.Storage.ForTenant(enrolTenant)
	require.NoError(t, err)
	bindings, err := tenant.ExternalAccountBindingDAO()
	require.NoError(t, err)
	require.NoError(t, bindings.Save(context.Background(), &entities.ExternalAccountBinding{
		NumericID:    entities.StringToEntityID(enrolBindingID()),
		ID:           enrolBindingID(),
		TenantID:     enrolTenant,
		MACKey:       encodedKey,
		MACAlgorithm: "HS256",
		Purpose:      entities.EABPurposeEndorse01,
		DeviceInfo:   &entities.EABDeviceInfo{EKPublicKeyHash: hex.EncodeToString(ekHash[:])},
		Status:       entities.EABStatusActive,
		CreatedAt:    time.Now(),
	}))
}

// approve stores an admin's approval of the endorsement request the program
// wrote in work, and returns the request.
func (s *attestedEnrolSuite) approve(t *testing.T, work string) endorsement.Request {
	t.Helper()
	encoded, err := os.ReadFile(filepath.Join(work, "endorsement-request.txt"))
	require.NoError(t, err)
	req, err := endorsement.ParseRequest(strings.TrimSpace(string(encoded)))
	require.NoError(t, err)
	require.Equal(t, readPEMFile(t, filepath.Join(work, "ek.pub"), "PUBLIC KEY")[0], req.EKPublic)
	require.NoError(t, s.Approvals.Put(context.Background(), endorsement.Approval{
		EKSHA256:   sha256.Sum256(req.EKPublic),
		MAC:        req.MAC,
		Nonce:      req.Nonce,
		Principal:  "admin",
		Tenant:     enrolTenant,
		ApprovedAt: time.Now(),
		Basis:      endorsement.BasisEndorsed,
	}))
	return req
}

// TestAttestedEnrolProgram_EndorseThenEnroll runs test/e2e/attestedenrol on
// the suite's swtpm: endorse-01 is refused until an admin approved the
// program's endorsement request, and then gives the TPM an EK certificate
// with which enroll-01 issues its IAK and IDevID certificates.
func TestAttestedEnrolProgram_EndorseThenEnroll(t *testing.T) {
	RequireSwtpm(t)
	bin := buildAttestedEnrol(t)
	startWithoutDeviceKeys(t)
	suite := newAttestedEnrolSuite(t, suiteEnrolConfig(t))
	work := t.TempDir()
	encodedKey, bindingArgs := newBindingKey(t)
	run := suite.program(t, bin, work, bindingArgs...)

	stdout, stderr, err := run("request")
	require.NoError(t, err, "request: %s%s", stdout, stderr)
	suite.bind(t, work, encodedKey)
	require.True(t, strings.HasPrefix(stdout, "TPM: tcp "+swtpmCommandAddress()), "the output must name the TPM first: %s", stdout)

	stdout, stderr, err = run("endorse")
	require.Error(t, err, "endorse-01 without an approval must fail: %s%s", stdout, stderr)
	require.Contains(t, stderr, "attestedenrol: endorse: ")
	require.Contains(t, stderr, "No admin of the account's tenant has approved this EK",
		"the refusal must be for the missing approval and nothing else")
	require.NoFileExists(t, filepath.Join(work, "ek.crt"))

	req := suite.approve(t, work)

	stdout, stderr, err = run("endorse", "enroll")
	require.NoError(t, err, "endorse enroll: %s%s", stdout, stderr)
	ek := requireIssuedFor(t, work, "ek", "ek-chain.pem", suite.Root)
	iak := requireIssuedFor(t, work, "iak", "enroll-chain.pem", suite.Root)
	idevid := requireIssuedFor(t, work, "idevid", "enroll-chain.pem", suite.Root)
	require.NotEqual(t, iak.PublicKey, idevid.PublicKey, "the IAK and the IDevID are two keys")
	require.NotEqual(t, ek.PublicKey, iak.PublicKey, "the IAK is not the endorsement key")
	fingerprint := sha256.Sum256(req.EKPublic)
	require.Equal(t, "attestedenrol-"+hex.EncodeToString(fingerprint[:16]), idevid.Subject.CommonName,
		"the IDevID must name the device by its endorsement key")

	// The IDevID the first enrolment left at its handle is the program's own.
	stdout, stderr, err = run("-serial", "BOARD-0042", "enroll")
	require.NoError(t, err, "enroll again: %s%s", stdout, stderr)
	again := requireIssuedFor(t, work, "idevid", "enroll-chain.pem", suite.Root)
	require.Equal(t, idevid.PublicKey, again.PublicKey, "the second enrolment certifies the same IDevID")
	require.Equal(t, "attestedenrol-BOARD-0042", again.Subject.CommonName, "a serial the caller gives is used")
}

// TestAttestedEnrolProgram_EndorseOnlyServer verifies that a server with
// endorse-01 on and enroll-01 off issues the EK certificate and refuses the
// order of the IAK and IDevID certificates: each of the two settings turns on
// the challenge it names.
func TestAttestedEnrolProgram_EndorseOnlyServer(t *testing.T) {
	RequireSwtpm(t)
	bin := buildAttestedEnrol(t)
	startWithoutDeviceKeys(t)
	cfg := suiteEnrolConfig(t)
	cfg.Challenges.Enroll01 = false
	suite := newAttestedEnrolSuite(t, cfg)
	work := t.TempDir()
	encodedKey, bindingArgs := newBindingKey(t)
	run := suite.program(t, bin, work, bindingArgs...)

	stdout, stderr, err := run("request")
	require.NoError(t, err, "request: %s%s", stdout, stderr)
	suite.bind(t, work, encodedKey)
	suite.approve(t, work)

	stdout, stderr, err = run("endorse")
	require.NoError(t, err, "endorse: %s%s", stdout, stderr)
	requireIssuedFor(t, work, "ek", "ek-chain.pem", suite.Root)

	stdout, stderr, err = run("enroll")
	require.Error(t, err, "enroll-01 is off: %s", stdout)
	require.Contains(t, stderr, "attestedenrol: enroll: ")
	require.Contains(t, stderr, "enroll-01 challenge not offered by server")
	require.NoFileExists(t, filepath.Join(work, "iak.crt"))
	require.NoFileExists(t, filepath.Join(work, "idevid.crt"))
}

// TestAttestedEnrolProgram_IssuesWithTheBoardConfig verifies that a server
// with the CA and the challenges of test/e2e/imx95-acme.yaml issues all three
// certificates: its endorsement CA signs the EK certificate, and enroll-01
// accepts that certificate by the trust anchor the file names. endorse-01
// keeps its external account binding, so the TPM is bound to one first, in a
// tenant that waives the hardware evidence.
func TestAttestedEnrolProgram_IssuesWithTheBoardConfig(t *testing.T) {
	RequireSwtpm(t)
	bin := buildAttestedEnrol(t)
	startWithoutDeviceKeys(t)
	cfg := boardEnrolConfig(t)
	require.False(t, cfg.EABOptional, "the board asks for an external account binding")
	suite := newAttestedEnrolSuite(t, cfg)
	work := t.TempDir()

	encodedKey, bindingArgs := newBindingKey(t)
	run := suite.program(t, bin, work, bindingArgs...)

	stdout, stderr, err := run("request")
	require.NoError(t, err, "request: %s%s", stdout, stderr)
	suite.bind(t, work, encodedKey)

	// The first order uses the binding up and gets no certificate. A repeat
	// in another work directory, as the script makes it, has the account key
	// through a link and the request, and nothing else.
	state := filepath.Join(t.TempDir(), "account.key")
	require.NoError(t, os.Symlink(state, filepath.Join(work, "account.key")))
	stdout, stderr, err = run("endorse")
	require.Error(t, err, "an EK nobody approved must be refused: %s", stdout)
	require.Contains(t, stderr, "No admin of the account's tenant has approved this EK")
	suite.approve(t, work)
	request, err := os.ReadFile(filepath.Join(work, "endorsement-request.txt"))
	require.NoError(t, err)
	work = t.TempDir()
	require.NoError(t, os.Symlink(state, filepath.Join(work, "account.key")))
	require.NoError(t, os.WriteFile(filepath.Join(work, "endorsement-request.txt"), request, 0o600))
	run = suite.program(t, bin, work, bindingArgs...)

	stdout, stderr, err = run("endorse", "enroll")
	require.NoError(t, err, "endorse enroll: %s%s", stdout, stderr)
	ek := requireIssuedFor(t, work, "ek", "ek-chain.pem", suite.Root)
	require.Equal(t, cfg.CA.EndorsementIdentity().Subject.CommonName, ek.Issuer.CommonName)
	requireIssuedFor(t, work, "iak", "enroll-chain.pem", suite.Root)
	requireIssuedFor(t, work, "idevid", "enroll-chain.pem", suite.Root)
}
