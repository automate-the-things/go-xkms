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

//go:build kubernetes

package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/publicsurface"
)

// The Kubernetes profiles issue only under a recorded cluster CA of the
// issuing tenant, never under the fixed root of profile_golden_test.go, so
// their goldens are guarded here (docs/SPEC.md row public-surface-stability)
// and live in testdata/profile-golden/kubernetes. The cluster CA's key is a
// fixed Ed25519 key and every name, time, serial and subject key is fixed, so
// a profile always yields the same DER although the test CA above the
// cluster CA is new on each run: a leaf carries nothing of it. Regenerate
// with -update-profile-golden, the flag profile_golden_test.go defines.
const kubernetesProfileGoldenDir = "testdata/profile-golden/kubernetes"

// kubernetesProfileGoldenTenant is the tenant every Kubernetes golden is
// issued to.
const kubernetesProfileGoldenTenant = "golden"

// kubernetesProfileGoldenTime is the fixed notBefore of every Kubernetes
// golden.
var kubernetesProfileGoldenTime = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// kubernetesGoldenProfiles are the profiles the kubernetes tag registers.
var kubernetesGoldenProfiles = []string{ProfileNameKubernetesClient, ProfileNameKubernetesServing}

// kubernetesGoldenClusterCA issues the cluster CA of the golden tenant under
// c, its key the fixed Ed25519 key, and records it for the tenant.
func kubernetesGoldenClusterCA(t *testing.T, c *CA) *kubeClusterCA {
	t.Helper()
	seed := sha256.Sum256([]byte("go-xkms public-surface-stability kubernetes golden cluster CA key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	signer, err := c.getSigner(context.Background())
	if err != nil {
		t.Fatalf("ca signer: %v", err)
	}
	c.mu.RLock()
	parent := c.getIssuingCertificate()
	c.mu.RUnlock()
	template := kubeRoleCATemplate(kubernetesProfileGoldenTenant, kubernetesRoleCluster)
	template.SerialNumber = big.NewInt(0x6b85)
	template.NotBefore = time.Now().Add(-time.Minute)
	template.NotAfter = parent.NotAfter
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatalf("issue the golden cluster CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.recordCertTenant(context.Background(), cert.SerialNumber, kubernetesProfileGoldenTenant); err != nil {
		t.Fatalf("record the golden cluster CA's tenant: %v", err)
	}
	return &kubeClusterCA{key: key, cert: cert}
}

// kubernetesGoldenSpec is the fixed spec a Kubernetes profile issues its
// golden from: a user and a group for kubernetes-client, a DNS and an IP
// name for kubernetes-serving.
func kubernetesGoldenSpec(t *testing.T, c *CA, cluster *kubeClusterCA, profile ProfileProvider) *CertificateSpec {
	t.Helper()
	scalar := sha256.Sum256([]byte("go-xkms public-surface-stability profile golden subject key"))
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar[:])
	if err != nil {
		t.Fatalf("fixed P-256 subject key: %v", err)
	}
	lifetime, ok := profile.(interface{ DefaultLifetime() time.Duration })
	if !ok {
		t.Fatalf("profile %s has no default lifetime", profile.Name())
	}
	serial := sha256.Sum256([]byte(profile.Name()))
	spec := &CertificateSpec{
		Serial:    new(big.Int).SetBytes(serial[:4]),
		NotBefore: kubernetesProfileGoldenTime,
		NotAfter:  kubernetesProfileGoldenTime.Add(lifetime.DefaultLifetime()),
		PublicKey: &key.PublicKey,
		Profile:   profile,
		Request: &CertificateRequest{
			TenantID:      kubernetesProfileGoldenTenant,
			issuingTenant: kubernetesProfileGoldenTenant,
			issuingSigner: cluster.key,
			issuingCert:   cluster.cert,
			issuingCA:     c,
		},
	}
	switch profile.Name() {
	case ProfileNameKubernetesClient:
		raw, err := KubernetesClientSubject("golden-user", []string{"golden-group"}, kubernetesProfileGoldenTenant)
		if err != nil {
			t.Fatalf("golden client subject: %v", err)
		}
		spec.RawSubject = raw
	case ProfileNameKubernetesServing:
		spec.Subject.CommonName = "kube-apiserver"
		spec.Subject.OrganizationalUnit = []string{kubernetesProfileGoldenTenant}
		spec.DNSNames = []string{"kubernetes.default.svc"}
		spec.IPAddresses = []net.IP{net.ParseIP("10.96.0.1")}
	default:
		t.Fatalf("no golden spec for profile %s", profile.Name())
	}
	return spec
}

// renderKubernetesGolden renders what a relying party depends on, so a
// mismatch names what changed.
func renderKubernetesGolden(cert *x509.Certificate) []string {
	lines := []string{
		"serial " + cert.SerialNumber.String(),
		"signature-algorithm " + cert.SignatureAlgorithm.String(),
		"issuer " + cert.Issuer.String(),
		"subject " + cert.Subject.String(),
		"not-before " + cert.NotBefore.UTC().Format(time.RFC3339),
		"not-after " + cert.NotAfter.UTC().Format(time.RFC3339),
	}
	for _, ext := range cert.Extensions {
		lines = append(lines, fmt.Sprintf("extension %s critical=%t %s", ext.Id, ext.Critical, hex.EncodeToString(ext.Value)))
	}
	return lines
}

// checkKubernetesGolden compares cert against the golden file of dir.
func checkKubernetesGolden(name, dir, file string, cert *x509.Certificate) error {
	path := filepath.Join(dir, file)
	data, err := fs.ReadFile(os.DirFS(dir), file)
	if err != nil {
		return fmt.Errorf("read profile golden %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("profile golden %s holds no CERTIFICATE block", path)
	}
	golden, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse profile golden %s: %w", path, err)
	}
	if err := publicsurface.Check("certificate profile "+name, renderKubernetesGolden(golden), renderKubernetesGolden(cert)); err != nil {
		return err
	}
	if !bytes.Equal(golden.Raw, cert.Raw) {
		return fmt.Errorf("%w: certificate profile %s: DER differs from its golden", publicsurface.ErrSurfaceChanged, name)
	}
	return nil
}

func TestKubernetesProfiles_IssueTheirGoldenCertificates(t *testing.T) {
	update := false
	if f := flag.Lookup("update-profile-golden"); f != nil {
		update = f.Value.String() == "true"
	}
	c := setupTestCA(t)
	cluster := kubernetesGoldenClusterCA(t, c)
	registry := NewDefaultProfileRegistry()
	for _, name := range kubernetesGoldenProfiles {
		t.Run(name, func(t *testing.T) {
			profile, err := registry.Get(name)
			if err != nil {
				t.Fatalf("the kubernetes tag registers no profile %s: %v", name, err)
			}
			issuer := &Issuer{Signer: cluster.key, Certificate: cluster.cert}
			cert, err := issuer.Issue(rand.Reader, kubernetesGoldenSpec(t, c, cluster, profile))
			if err != nil {
				t.Fatalf("issue the golden certificate of profile %s: %v", name, err)
			}
			path := filepath.Join(kubernetesProfileGoldenDir, name+".pem")
			if update {
				body := fmt.Sprintf("Golden certificate of the %q certificate profile (docs/SPEC.md row\n"+
					"public-surface-stability), issued under a recorded tenant cluster CA by\n"+
					"pkg/ca/profile_kubernetes_golden_test.go. Regenerate with\n"+
					"-update-profile-golden -tags kubernetes; from the release-candidate freeze\n"+
					"only an additive change is allowed.\n\n", name) +
					string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
				if err := os.MkdirAll(kubernetesProfileGoldenDir, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := checkKubernetesGolden(name, kubernetesProfileGoldenDir, name+".pem", cert); err != nil {
				t.Fatalf("an incompatible change of a certificate profile (docs/SPEC.md row public-surface-stability); "+
					"before the release-candidate freeze regenerate with -update-profile-golden: %v", err)
			}
		})
	}
}

// TestKubernetesProfiles_EveryGoldenNamesATaggedProfile refuses a golden of
// a profile the kubernetes tag no longer registers.
func TestKubernetesProfiles_EveryGoldenNamesATaggedProfile(t *testing.T) {
	entries, err := os.ReadDir(kubernetesProfileGoldenDir)
	if err != nil {
		t.Fatalf("read %s: %v", kubernetesProfileGoldenDir, err)
	}
	var goldens []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".pem"); ok {
			goldens = append(goldens, name)
		}
	}
	slices.Sort(goldens)
	want := slices.Sorted(slices.Values(kubernetesGoldenProfiles))
	if err := publicsurface.Check("kubernetes certificate profiles", goldens, want); err != nil {
		t.Fatalf("the kubernetes profiles differ from their goldens: %v", err)
	}
	registered := NewDefaultProfileRegistry().List()
	for _, name := range want {
		if !slices.Contains(registered, name) {
			t.Errorf("the kubernetes tag registers no profile %s", name)
		}
	}
}

// TestKubernetesProfiles_GoldenRefusesAChangedCertificate proves the guard
// fails: the serving certificate checked against the client golden is
// refused.
func TestKubernetesProfiles_GoldenRefusesAChangedCertificate(t *testing.T) {
	c := setupTestCA(t)
	cluster := kubernetesGoldenClusterCA(t, c)
	serving, err := (&Issuer{Signer: cluster.key, Certificate: cluster.cert}).Issue(rand.Reader,
		kubernetesGoldenSpec(t, c, cluster, NewKubernetesServingProfile()))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkKubernetesGolden(ProfileNameKubernetesClient,
		kubernetesProfileGoldenDir, ProfileNameKubernetesClient+".pem", serving); !errors.Is(err, publicsurface.ErrSurfaceChanged) {
		t.Fatalf("a certificate of another profile must be refused as a changed surface, got %v", err)
	}
}
