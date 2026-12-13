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

package ca

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// softwareEKDevice plays a genuine device in software: it holds the private
// half of an EK whose certificate chains to a manufacturer root, so a test
// can answer a credential challenge the way the device's
// TPM2_ActivateCredential would (TCG TPM 2.0 Part 1, section 24).
type softwareEKDevice struct {
	ekKey   crypto.PrivateKey // *rsa.PrivateKey or *ecdsa.PrivateKey
	ekCert  *x509.Certificate
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	akKey   crypto.Signer
	area    []byte
	// nameHash and symBits are the EK template's name algorithm and AES
	// key size: what the device's TPM uses to recover the seed and the
	// credential (TCG EK Credential Profile, EK templates L-1 to H-7).
	nameHash crypto.Hash
	symBits  int
}

func newSoftwareEKDevice(t *testing.T) *softwareEKDevice {
	t.Helper()
	ekKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return newSoftwareEKDeviceWith(t, ekKey, crypto.SHA256, 128)
}

// newSoftwareEKDeviceWith builds a software device whose EK is ekKey under
// an EK template with name algorithm nameHash and an AES key of symBits.
func newSoftwareEKDeviceWith(t *testing.T, ekKey crypto.Signer, nameHash crypto.Hash, symBits int) *softwareEKDevice {
	t.Helper()
	root, rootKey := newTestEKRoot(t, "Test TPM Manufacturer Root")
	template := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "Software Device EK"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
		// The TCG EK credential profile's purpose, not a general-purpose
		// usage: only this marks the key as an endorsement key.
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDTCGKpEKCertificate},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, ekKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	ekCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	akKey := generateTestECDSAKey(t)
	return &softwareEKDevice{
		ekKey:    ekKey,
		ekCert:   ekCert,
		root:     root,
		rootKey:  rootKey,
		akKey:    akKey,
		area:     akPublicArea(t, akKey, akAttrs{}),
		nameHash: nameHash,
		symBits:  symBits,
	}
}

// trust configures ca to trust the device's manufacturer root and nothing
// else about the device.
func (d *softwareEKDevice) trust(t *testing.T, ca *CA) {
	t.Helper()
	if ca.config == nil {
		ca.config = &MultiIdentityCAConfig{}
	}
	ca.config.TCGConfig = trustAnchorsFile(t, d.root)
}

// activate recovers the secret a challenge protects, exactly as
// TPM2_ActivateCredential does with the EK and the AK the challenge names:
// decrypt the seed with the EK, check the integrity HMAC over the encrypted
// identity and the AK Name, then decrypt the identity with AES-128-CFB.
func (d *softwareEKDevice) activate(t *testing.T, ch *AKChallenge) ([]byte, error) {
	t.Helper()
	name, err := tpm2.ActivationKeyName(d.area)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := d.recoverSeed(ch.EncryptedSecret)
	if err != nil {
		return nil, err
	}
	blob := ch.CredentialBlob
	if len(blob) < 2 {
		return nil, errors.New("credential blob too short")
	}
	macSize := int(binary.BigEndian.Uint16(blob))
	if len(blob) < 2+macSize {
		return nil, errors.New("credential blob truncated")
	}
	integrity, encIdentity := blob[2:2+macSize], blob[2+macSize:]

	digestBits := d.nameHash.Size() * 8
	mac := hmac.New(d.nameHash.New, gotpm.KDFa(d.nameHash, seed, "INTEGRITY", nil, nil, digestBits))
	mac.Write(encIdentity)
	mac.Write(name)
	if !hmac.Equal(mac.Sum(nil), integrity) {
		return nil, errors.New("credential integrity check failed")
	}

	block, err := aes.NewCipher(gotpm.KDFa(d.nameHash, seed, "STORAGE", name, nil, d.symBits))
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(encIdentity))
	feedback := make([]byte, aes.BlockSize)
	stream := make([]byte, aes.BlockSize)
	for off := 0; off < len(encIdentity); off += aes.BlockSize {
		block.Encrypt(stream, feedback)
		end := min(off+aes.BlockSize, len(encIdentity))
		for i := off; i < end; i++ {
			plain[i] = encIdentity[i] ^ stream[i-off]
		}
		copy(feedback, encIdentity[off:end])
	}
	if len(plain) < 2 {
		return nil, errors.New("credential identity too short")
	}
	size := int(binary.BigEndian.Uint16(plain))
	if len(plain) < 2+size {
		return nil, errors.New("credential identity truncated")
	}
	return plain[2 : 2+size], nil
}

// recoverSeed recovers the credential seed from the encrypted secret as the
// EK's TPM does: RSA-OAEP under the template's name algorithm, or ECDH with
// the ephemeral point and KDFe (TCG TPM 2.0 Part 1, Annex B and C).
func (d *softwareEKDevice) recoverSeed(encSecret []byte) ([]byte, error) {
	switch key := d.ekKey.(type) {
	case *rsa.PrivateKey:
		return rsa.DecryptOAEP(d.nameHash.New(), nil, key, encSecret, []byte("IDENTITY\x00"))
	case *ecdsa.PrivateKey:
		point, err := gotpm.Unmarshal[gotpm.TPMSECCPoint](encSecret)
		if err != nil {
			return nil, err
		}
		size := (key.Curve.Params().BitSize + 7) / 8
		if len(point.X.Buffer) > size || len(point.Y.Buffer) > size {
			return nil, errors.New("ephemeral point too large")
		}
		raw := make([]byte, 1+2*size)
		raw[0] = 4
		copy(raw[1+size-len(point.X.Buffer):1+size], point.X.Buffer)
		copy(raw[1+2*size-len(point.Y.Buffer):], point.Y.Buffer)
		priv, err := key.ECDH()
		if err != nil {
			return nil, err
		}
		ephemeral, err := priv.Curve().NewPublicKey(raw)
		if err != nil {
			return nil, err
		}
		z, err := priv.ECDH(ephemeral)
		if err != nil {
			return nil, err
		}
		ekX := priv.PublicKey().Bytes()[1 : 1+size]
		return gotpm.KDFe(d.nameHash, z, "IDENTITY", raw[1:1+size], ekX, d.nameHash.Size()*8), nil
	default:
		return nil, errors.New("unsupported EK key type")
	}
}

func akRequest(tenantID string) *CertificateRequest {
	return &CertificateRequest{
		Subject:  Subject{CommonName: "Device AK", Organization: "Test Org"},
		TenantID: tenantID,
	}
}

// TestAKChallenge_NormallyComposedCA_DeviceActivates proves a CA composed
// the way the daemon composes it -- no TPM of its own -- builds a challenge
// a genuine device answers, and issues the AK certificate on that answer.
func TestAKChallenge_NormallyComposedCA_DeviceActivates(t *testing.T) {
	ca := setupTestCA(t)
	device := newSoftwareEKDevice(t)
	device.trust(t, ca)
	ctx := context.Background()

	ch, err := ca.ChallengeAKCertificate(ctx, akRequest(testTenant), device.area, device.ekCert.Raw)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	secret, err := device.activate(t, ch)
	if err != nil {
		t.Fatalf("device activation error = %v", err)
	}
	cert, err := ca.ActivateAKCertificate(ctx, ch.ID, testTenant, secret)
	if err != nil {
		t.Fatalf("ActivateAKCertificate() error = %v", err)
	}
	if !cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(device.akKey.Public()) {
		t.Fatal("certificate does not carry the device's AK")
	}
}

// TestAKChallenge_EKTemplates proves the challenge is wrapped with the EK
// template the device's TPM uses for its EK -- the TCG EK Credential
// Profile's name algorithm and AES key size for the key's type and size --
// so a genuine high-range EK can activate it: a P-384 EK (template H-3:
// SHA-384, AES-256) as well as an RSA-2048 EK (L-1/H-1: SHA-256, AES-128).
func TestAKChallenge_EKTemplates(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		device func(t *testing.T) *softwareEKDevice
	}{
		{"RSA-2048 SHA-256 AES-128", newSoftwareEKDevice},
		{"P-256 SHA-256 AES-128", func(t *testing.T) *softwareEKDevice {
			return newSoftwareEKDeviceWith(t, p256, crypto.SHA256, 128)
		}},
		{"P-384 SHA-384 AES-256", func(t *testing.T) *softwareEKDevice {
			return newSoftwareEKDeviceWith(t, p384, crypto.SHA384, 256)
		}},
		{"RSA-3072 SHA-384 AES-256", func(t *testing.T) *softwareEKDevice {
			return newSoftwareEKDeviceWith(t, rsa3072, crypto.SHA384, 256)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := setupTestCA(t)
			device := tc.device(t)
			device.trust(t, ca)
			ctx := context.Background()

			ch, err := ca.ChallengeAKCertificate(ctx, akRequest(testTenant), device.area, device.ekCert.Raw)
			if err != nil {
				t.Fatalf("ChallengeAKCertificate() error = %v", err)
			}
			secret, err := device.activate(t, ch)
			if err != nil {
				t.Fatalf("device activation error = %v", err)
			}
			if _, err := ca.ActivateAKCertificate(ctx, ch.ID, testTenant, secret); err != nil {
				t.Fatalf("ActivateAKCertificate() error = %v", err)
			}
		})
	}
}

// TestAKChallenge_UnsupportedEKTemplateRefused proves an EK whose key no TCG
// EK template describes gets no challenge, and nothing is stored: the CA
// cannot know the parameters its TPM would use.
func TestAKChallenge_UnsupportedEKTemplateRefused(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := setupTestCA(t)
	device := newSoftwareEKDeviceWith(t, p224, crypto.SHA256, 128)
	device.trust(t, ca)

	if _, err := ca.ChallengeAKCertificate(context.Background(), akRequest(testTenant), device.area, device.ekCert.Raw); !errors.Is(err, ErrTCGInvalidEKCert) {
		t.Fatalf("error = %v, want ErrTCGInvalidEKCert", err)
	}
	keys, err := ca.revocationStore.List(context.Background(), akChallengeKeyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Fatalf("an unsupported EK left %d pending challenge record(s)", len(keys))
	}
}

// recordingTPM is a CA-side TPM that counts TPM2_MakeCredential calls. A
// challenge built on a server TPM sends the secret across its bus in the
// command's Credential parameter, so the challenge step must never call it.
type recordingTPM struct {
	tpm2.TrustedPlatformModule
	calls atomic.Int32
}

func (r *recordingTPM) MakeCredentialWithExternalEK(_ *x509.Certificate, _, _ []byte) ([]byte, []byte, []byte, error) {
	r.calls.Add(1)
	return []byte("tpm-blob"), []byte("tpm-secret"), nil, nil
}

// TestAKChallenge_NeverUsesTheCATPM proves the challenge is built in
// software from public material even when the CA has a TPM, so the secret
// never crosses a TPM bus in plaintext.
func TestAKChallenge_NeverUsesTheCATPM(t *testing.T) {
	ca := setupTestCA(t)
	device := newSoftwareEKDevice(t)
	device.trust(t, ca)
	prev := ca.getTPM()
	t.Cleanup(func() { ca.SetTPM(prev) })
	serverTPM := &recordingTPM{}
	ca.SetTPM(serverTPM)
	ctx := context.Background()

	ch, err := ca.ChallengeAKCertificate(ctx, akRequest(testTenant), device.area, device.ekCert.Raw)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() error = %v", err)
	}
	if n := serverTPM.calls.Load(); n != 0 {
		t.Fatalf("the challenge step called TPM2_MakeCredential on the CA TPM %d time(s)", n)
	}
	secret, err := device.activate(t, ch)
	if err != nil {
		t.Fatalf("device activation error = %v", err)
	}
	if _, err := ca.ActivateAKCertificate(ctx, ch.ID, testTenant, secret); err != nil {
		t.Fatalf("ActivateAKCertificate() error = %v", err)
	}
}

// TestAKActivation_RedeemedOnAnotherReplica proves a challenge one CA
// replica creates is redeemed on another replica that shares the CA's
// replicated store -- or on the same CA after a restart -- and is consumed
// there for every replica.
func TestAKActivation_RedeemedOnAnotherReplica(t *testing.T) {
	nodeA := setupTestCA(t)
	device := newSoftwareEKDevice(t)
	device.trust(t, nodeA)
	// nodeB shares A's keys, certificates and replicated store, as a
	// second replica of one CA does; it holds no state A created.
	nodeB := newClusterPeer(t, nodeA)
	nodeB.serialGen = NewSerialGenerator(NewMemoryStorage())
	nodeB.initialized.Store(true)
	ctx := context.Background()

	ch, err := nodeA.ChallengeAKCertificate(ctx, akRequest(testTenant), device.area, device.ekCert.Raw)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() on A error = %v", err)
	}
	secret, err := device.activate(t, ch)
	if err != nil {
		t.Fatalf("device activation error = %v", err)
	}
	if _, err := nodeB.ActivateAKCertificate(ctx, ch.ID, testTenant, secret); err != nil {
		t.Fatalf("ActivateAKCertificate() on B error = %v", err)
	}
	if _, err := nodeA.ActivateAKCertificate(ctx, ch.ID, testTenant, secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("replay on A: error = %v, want ErrTCGAKChallengeUnknown", err)
	}
}

// TestAKActivation_OtherIssuerSharingTheStoreRefused proves a challenge is
// bound to the issuer that created it. NewCA hands its root and intermediate
// one replicated store; a challenge created on one issuer must not be
// consumed or signed by another issuer sharing that store, and the refusal
// leaves the challenge for its own issuer to redeem.
func TestAKActivation_OtherIssuerSharingTheStoreRefused(t *testing.T) {
	intermediate := setupTestCA(t)
	root := setupTestCA(t)
	root.revocationStore = intermediate.revocationStore
	device := newSoftwareEKDevice(t)
	device.trust(t, intermediate)
	device.trust(t, root)
	ctx := context.Background()

	ch, err := intermediate.ChallengeAKCertificate(ctx, akRequest(testTenant), device.area, device.ekCert.Raw)
	if err != nil {
		t.Fatalf("ChallengeAKCertificate() on the intermediate error = %v", err)
	}
	secret, err := device.activate(t, ch)
	if err != nil {
		t.Fatalf("device activation error = %v", err)
	}
	if cert, err := root.ActivateAKCertificate(ctx, ch.ID, testTenant, secret); !errors.Is(err, ErrTCGAKChallengeUnknown) {
		t.Fatalf("redeem on the root: issued = %t, error = %v, want ErrTCGAKChallengeUnknown", cert != nil, err)
	}
	cert, err := intermediate.ActivateAKCertificate(ctx, ch.ID, testTenant, secret)
	if err != nil {
		t.Fatalf("redeem on the intermediate after the root's refusal: error = %v", err)
	}
	if err := cert.CheckSignatureFrom(intermediate.getIssuingCertificate()); err != nil {
		t.Fatalf("AK certificate is not signed by the issuer that created the challenge: %v", err)
	}
}
