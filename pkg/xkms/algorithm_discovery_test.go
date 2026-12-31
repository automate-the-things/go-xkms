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

package xkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestAlgorithms_ListsEveryKind pins the longer discovery answer of the
// crypto-agility contract §1: besides the signing and encapsulation key
// algorithms, it lists signatures, hashes, AEADs, key wraps and suites, each
// a canonical name of its kind.
func TestAlgorithms_ListsEveryKind(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	resp, err := newCryptoPolicyService(t).Algorithms(context.Background())
	require.NoError(t, err)
	// The signatures come from the backends' signing keys; this service
	// wires none, so they are taken from a build with classical and
	// post-quantum signing backends.
	assert.Empty(t, resp.Signatures, "no signing backend, no signature")
	resp.Signatures = BuildAlgorithmsResponse([]BackendType{BackendSoftware, "quantum"}, stubCapabilities(map[string]types.Capabilities{
		"software": {Keys: true, KeyAlgorithms: classicalKeys},
		"quantum":  {QuantumSigning: true, KeyAlgorithms: types.KeyAlgorithms{MLDSA: quantumKeys.MLDSA}},
	})).Signatures

	lists := map[cryptoagility.Kind][]string{
		cryptoagility.KindSignature: resp.Signatures,
		cryptoagility.KindHash:      resp.Hashes,
		cryptoagility.KindAEAD:      resp.AEADs,
		cryptoagility.KindKeyWrap:   resp.KeyWraps,
		cryptoagility.KindSuite:     resp.Suites,
	}
	for kind, names := range lists {
		require.NotEmpty(t, names, "discovery lists no %s", kind)
		assert.IsIncreasing(t, names, "%s names are sorted", kind)
		for _, n := range names {
			_, err := cryptoagility.ParseName(kind, n)
			assert.NoError(t, err, "%s %q is not a canonical name", kind, n)
		}
	}
	assert.Contains(t, resp.Signatures, string(types.SigECDSAWithSHA384))
	assert.Contains(t, resp.Hashes, string(types.HashSHA512))
	assert.Contains(t, resp.AEADs, string(types.AEADAES256GCM))
	assert.Contains(t, resp.KeyWraps, string(types.WrapAES256KWP))
	assert.Contains(t, resp.Signatures, string(types.SigSHA256WithRSAPSS))
	assert.Contains(t, resp.Signatures, string(types.SigEd25519))
	assert.Contains(t, resp.Signatures, string(types.QuantumAlgorithmMLDSA65))
	assert.Contains(t, resp.Suites, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM")
}

// TestAlgorithms_AnonymousGetsNoTenantSet proves only an authenticated
// caller gets an allowed set, and that it is its own tenant's: the operator
// and the tenant policy both filter it.
func TestAlgorithms_AnonymousGetsNoTenantSet(t *testing.T) {
	svc := newCryptoPolicyService(t)
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0,
		digestPolicy(types.HashSHA384, types.HashSHA512))
	require.NoError(t, err)
	_, err = setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0,
		digestPolicy(types.HashSHA512))
	require.NoError(t, err)

	anon, err := svc.Algorithms(context.Background())
	require.NoError(t, err)
	assert.Nil(t, anon.Allowed, "an anonymous caller gets no tenant set")

	got, err := svc.Algorithms(tenantCtx("tenant-a"))
	require.NoError(t, err)
	require.NotNil(t, got.Allowed)
	assert.Equal(t, "tenant-a", got.Allowed.Tenant)
	require.Len(t, got.Allowed.Uses, len(cryptoagility.Uses()))

	byUse := make(map[string]types.AllowedUse)
	for _, u := range got.Allowed.Uses {
		byUse[u.Use] = u
	}
	digest := byUse[string(cryptoagility.UseMeasurementLogDigest)]
	assert.Equal(t, []string{string(types.HashSHA512)}, digest.Allowed, "tenant narrows the operator's set")
	assert.Equal(t, string(types.HashSHA512), digest.Default, "default replaced by the strongest allowed")

	other, err := svc.Algorithms(tenantCtx("tenant-b"))
	require.NoError(t, err)
	require.NotNil(t, other.Allowed)
	for _, u := range other.Allowed.Uses {
		if u.Use == string(cryptoagility.UseMeasurementLogDigest) {
			assert.Equal(t, []string{string(types.HashSHA384), string(types.HashSHA512)}, u.Allowed,
				"a tenant without a policy gets the operator's set")
			assert.Equal(t, string(types.HashSHA384), u.Default)
		}
	}

	stored := byUse[string(cryptoagility.UseStoredSecret)]
	assert.Contains(t, stored.Allowed, string(types.AEADAES256GCM), "a use without policy allows every supported name")
	assert.Equal(t, string(types.AEADAES256GCM), stored.Default)
}

// TestAlgorithms_DefaultIsWhatTheUseSelects: discovery reports the
// default a call would really select: the format's own value where the
// policies permit it, and for a use whose default is the CA key's
// algorithm, the name chosen under that key; with no CA, no default.
func TestAlgorithms_DefaultIsWhatTheUseSelects(t *testing.T) {
	defaults := func(svc *XKMSService) map[string]string {
		got, err := svc.Algorithms(tenantCtx("tenant-a"))
		require.NoError(t, err)
		require.NotNil(t, got.Allowed)
		out := make(map[string]string)
		for _, u := range got.Allowed.Uses {
			out[u.Use] = u.Default
		}
		return out
	}
	svc := newCryptoPolicyService(t)
	d := defaults(svc)
	assert.Empty(t, d[string(cryptoagility.UseImageLayerCipher)], "no image-layer encryption implementation, no default (finding 9 of #3319 round 15)")
	assert.Equal(t, cryptoagility.UseLUKS2Cipher.FormatDefault(), d[string(cryptoagility.UseLUKS2Cipher)])
	assert.Empty(t, d[string(cryptoagility.UseCertificateIssuerSignature)], "no CA key, no key-derived default")

	// The CA key the service reads is the one the defaults are chosen under.
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Discovery Root", edKey)})
	signer := svc.signerKey()
	require.NotNil(t, signer)
	assert.Equal(t, cryptoagility.Name(types.AlgorithmEd25519), signer.Algorithm)

	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: types.AlgorithmEd25519.String()},
		{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP384)}},
		{Algorithm: string(types.QuantumAlgorithmMLDSA87), PostQuantum: true},
	}, Signatures: []string{
		string(types.SigEd25519), string(types.SigECDSAWithSHA384), string(types.QuantumAlgorithmMLDSA87)}}
	got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, signer, signer)
	require.NoError(t, err)
	byUse := make(map[string]string)
	for _, u := range got.Uses {
		byUse[u.Use] = u.Default
	}
	for _, u := range []cryptoagility.Use{cryptoagility.UseCertificateIssuerSignature, cryptoagility.UseTransparencyLogSignature} {
		assert.Equal(t, string(types.SigEd25519), byUse[string(u)], "%s takes the CA key's algorithm, not the strongest name", u)
	}
}

// TestAlgorithms_NoChannelGroupUntilAChannelAppliesTheUse: no server or
// client chooses its TLS group by the channel key-exchange use yet, so
// discovery reports the use with no group and no default, also where a
// backend declares keys on a curve that shares its name with a group. The
// curve stays a certificate curve, and a policy can name the use.
func TestAlgorithms_NoChannelGroupUntilAChannelAppliesTheUse(t *testing.T) {
	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP384)}},
	}, Signatures: []string{string(types.SigECDSAWithSHA384)}}
	for _, operator := range []*cryptoagility.Policy{nil, {Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseChannelKeyExchange, RequiredClass: cryptoagility.ClassHybrid},
	}}} {
		got, err := allowedAlgorithms(resp, "tenant-a", operator, nil, nil, nil)
		require.NoError(t, err)
		byUse := make(map[string]types.AllowedUse)
		for _, u := range got.Uses {
			byUse[u.Use] = u
		}
		channel, listed := byUse[string(cryptoagility.UseChannelKeyExchange)]
		assert.True(t, listed, "discovery lists the use")
		assert.Empty(t, channel.Allowed)
		assert.Empty(t, channel.Default)
		assert.Equal(t, []string{string(types.CurveP384)}, byUse[string(cryptoagility.UseUnitCertificateCurve)].Allowed)
	}
}

// issuerRecordsFake resolves each tenant's signing CA certificate, fails
// with the error errs holds for a tenant, or reports a tenant it has
// neither for as having no issuer (ErrCertNotFound).
type issuerRecordsFake struct {
	TenantRecords
	certs map[string]*x509.Certificate
	errs  map[string]error
}

func (f *issuerRecordsFake) TenantIssuerCertificate(_ context.Context, tenantID string) (*x509.Certificate, error) {
	if err := f.errs[tenantID]; err != nil {
		return nil, err
	}
	cert, ok := f.certs[tenantID]
	if !ok {
		return nil, fmt.Errorf("no signing CA: %w", ErrCertNotFound)
	}
	return cert, nil
}

// TestAlgorithms_IssuerDefaultIsTheTenantsCA: the certificate-issuer
// default is chosen under the key of the CA that signs the caller's
// tenant's certificates, not the service-wide CA's, while the
// transparency-log default stays with the service-wide CA key.
func TestAlgorithms_IssuerDefaultIsTheTenantsCA(t *testing.T) {
	globalKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, tenantKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	svc := newCryptoPolicyService(t)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Global Root", globalKey)})
	global := svc.signerKey()
	require.NotNil(t, global)
	assert.Equal(t, global, svc.tenantIssuerKey(context.Background(), "tenant-a"),
		"without tenant records the service-wide CA signs every certificate")

	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{
		"tenant-a": selfSignedCA(t, "Tenant A Root", tenantKey),
	}})
	issuer := svc.tenantIssuerKey(context.Background(), "tenant-a")
	require.NotNil(t, issuer)
	assert.Equal(t, cryptoagility.Name(types.AlgorithmEd25519), issuer.Algorithm, "the tenant's own CA key")
	assert.Nil(t, svc.tenantIssuerKey(context.Background(), "tenant-b"), "an unresolved tenant CA gives no key")

	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: types.AlgorithmEd25519.String()},
		{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256)}},
	}, Signatures: []string{string(types.SigEd25519), string(types.SigECDSAWithSHA256)}}
	got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, issuer, global)
	require.NoError(t, err)
	byUse := make(map[string]string)
	for _, u := range got.Uses {
		byUse[u.Use] = u.Default
	}
	assert.Equal(t, string(types.SigEd25519), byUse[string(cryptoagility.UseCertificateIssuerSignature)])
	assert.Equal(t, string(types.SigECDSAWithSHA256), byUse[string(cryptoagility.UseTransparencyLogSignature)])
}

// TestAlgorithms_IssuerSignatureOfAKMSIssuerOutsideTheBackends: a tenant
// issuer held in a KMS outside the backends (an Ed25519 CA beside an
// ECDSA-only inventory) still lists, and defaults to, the signature its
// own key makes, under both policies (finding 7 of #3319 round 16).
func TestAlgorithms_IssuerSignatureOfAKMSIssuerOutsideTheBackends(t *testing.T) {
	issuer := &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmEd25519)}
	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256)}},
	}, Signatures: []string{string(types.SigECDSAWithSHA256)}}
	issuerUse := func(tenantPolicy *cryptoagility.Policy) types.AllowedUse {
		t.Helper()
		got, err := allowedAlgorithms(resp, "tenant-a", nil, tenantPolicy, issuer, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseCertificateIssuerSignature) {
				return u
			}
		}
		t.Fatal("no issuer use")
		return types.AllowedUse{}
	}
	u := issuerUse(nil)
	assert.Contains(t, u.Allowed, string(types.SigEd25519), "the issuer's own signature")
	assert.Contains(t, u.Allowed, string(types.SigECDSAWithSHA256), "the declared keys' signatures stay")
	assert.Equal(t, string(types.SigEd25519), u.Default)

	u = issuerUse(&cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseCertificateIssuerSignature,
		Retired: []cryptoagility.Retirement{{Name: cryptoagility.Name(types.SigEd25519)}}}}})
	assert.NotContains(t, u.Allowed, string(types.SigEd25519), "the tenant policy applies to the issuer's signature")
	assert.Empty(t, u.Default)
}

// TestAlgorithms_KeyServiceWrapNeedsADeclaredWrappingKey: on an ECDSA-only
// deployment no key-service wrap is offered, though a keyless rating
// would admit RSA-OAEP under a hypothetical RSA-4096 key; a backend's
// declared AES-256 key brings the AES-256 wraps back (finding 6 of #3319
// round 11).
func TestAlgorithms_KeyServiceWrapNeedsADeclaredWrappingKey(t *testing.T) {
	resp := &types.AlgorithmsResponse{
		Signing:  []types.AlgorithmInfo{{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256)}}},
		KeyWraps: []string{string(types.WrapRSAOAEPSHA256), string(types.WrapAES256KWP)},
	}
	policy := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseKeyServiceWrap, MinStrength: 128}}}
	wrapUse := func(inventory declaredInventory) types.AllowedUse {
		t.Helper()
		got, err := allowedAlgorithmsUnder(resp, inventory, "tenant-a", policy, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseKeyServiceWrap) {
				return u
			}
		}
		t.Fatal("no key-service-wrap use")
		return types.AllowedUse{}
	}
	u := wrapUse(inventoryOf(resp))
	assert.Empty(t, u.Allowed, "no declared key wraps a service key")
	assert.Empty(t, u.Default)

	u = wrapUse(inventoryOf(resp, &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmAES), Bits: 256}))
	assert.Equal(t, []string{string(types.WrapAES256KWP)}, u.Allowed)
	assert.Equal(t, string(types.WrapAES256KWP), u.Default)
}

// symCapsBackend is a backend whose provider is of the given type and
// declares the given capabilities, and nothing else: discovery reads only
// KeyProvider().Type() and KeyProvider().Capabilities().
type symCapsBackend struct {
	Backend
	typ  types.BackendType
	caps types.Capabilities
}

func (b symCapsBackend) KeyProvider() types.KeyProvider {
	return symCapsProvider{typ: b.typ, caps: b.caps}
}

type symCapsProvider struct {
	types.KeyProvider
	typ  types.BackendType
	caps types.Capabilities
}

func (p symCapsProvider) Type() types.BackendType          { return p.typ }
func (p symCapsProvider) Capabilities() types.Capabilities { return p.caps }

// TestAlgorithms_KeyServiceWrapNeedsRawMaterialForAESKWP: on an AWS
// KMS-only deployment, whose AES key never releases its raw material and
// whose encrypter returns one opaque blob with no nonce or tag, discovery
// offers no key-service wrap: not AES_256_KWP or AES_KWP, which
// WrapKeyByID runs with the raw key, nor AES_GCM, whose framing needs the
// nonce and tag apart; a software backend's AES-256 key brings them all
// back (finding 5 of #3319 round 13, finding 5 of round 14). The backends
// are registered under their own type names here; the alias test below
// renames them.
func TestAlgorithms_KeyServiceWrapNeedsRawMaterialForAESKWP(t *testing.T) {
	aes := types.Capabilities{KeyAlgorithms: types.KeyAlgorithms{Symmetric: []types.SymmetricAlgorithm{types.SymmetricAES256GCM}}}
	resp := &types.AlgorithmsResponse{
		Signing:  []types.AlgorithmInfo{{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256)}}},
		KeyWraps: []string{string(types.WrapAES256KWP), string(types.WrapAESKWP), string(types.WrapAESGCM)},
	}
	wrapUse := func(backends map[string]Backend) types.AllowedUse {
		t.Helper()
		svc := &XKMSService{backends: backends}
		got, err := allowedAlgorithmsUnder(resp, inventoryOf(resp, svc.declaredSymmetricKeys()...), "tenant-a", nil, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseKeyServiceWrap) {
				return u
			}
		}
		t.Fatal("no key-service-wrap use")
		return types.AllowedUse{}
	}
	aws := symCapsBackend{typ: types.BackendTypeAWSKMS, caps: aes}
	software := symCapsBackend{typ: types.BackendTypeSoftware, caps: aes}
	u := wrapUse(map[string]Backend{string(types.BackendTypeAWSKMS): aws})
	assert.Empty(t, u.Allowed, "an AWS KMS AES key can perform no key-service wrap")
	assert.Empty(t, u.Default)

	u = wrapUse(map[string]Backend{
		string(types.BackendTypeAWSKMS):   aws,
		string(types.BackendTypeSoftware): software,
	})
	assert.Equal(t, []string{string(types.WrapAES256KWP), string(types.WrapAESGCM), string(types.WrapAESKWP)}, u.Allowed)
	assert.Equal(t, string(types.WrapAES256KWP), u.Default)

	// A PKCS#11 key frames its GCM nonce and tag but keeps its material.
	u = wrapUse(map[string]Backend{"hsm": symCapsBackend{typ: types.BackendTypePKCS11, caps: aes}})
	assert.Equal(t, []string{string(types.WrapAESGCM)}, u.Allowed)

	// The registered name is a configurable alias: a software backend
	// registered as tenant-store keeps every wrap, and an AWS KMS backend
	// registered as software gains none (finding 6 of #3319 round 14).
	u = wrapUse(map[string]Backend{"tenant-store": software})
	assert.Equal(t, []string{string(types.WrapAES256KWP), string(types.WrapAESGCM), string(types.WrapAESKWP)}, u.Allowed)
	u = wrapUse(map[string]Backend{string(types.BackendTypeSoftware): aws})
	assert.Empty(t, u.Allowed, "an AWS KMS backend named software is still AWS KMS")
}

// TestAlgorithms_LogDefaultIsWhatTheLogSignerProduces: the
// transparency-log default comes from the names the log head signer
// (pkg/ca/tlog) produces: ECDSA with SHA-256 under a P-256 key, none
// under a P-384 or RSA key, while the certificate issuer's default is
// the signature pkg/ca selects for the key.
// TestAlgorithms_ImageLayerWrapNeedsADeclaredWrappingKey: the image
// layer key is wrapped under a named tenant image key go-xkms holds, so
// on an ECDSA-only deployment AES_256_KWP is neither offered nor the
// default; a declared AES-256 key brings it back (finding 7 of #3319
// round 12).
func TestAlgorithms_ImageLayerWrapNeedsADeclaredWrappingKey(t *testing.T) {
	resp := &types.AlgorithmsResponse{
		Signing:  []types.AlgorithmInfo{{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256)}}},
		KeyWraps: []string{string(types.WrapAES256KWP)},
	}
	imageUse := func(inventory declaredInventory) types.AllowedUse {
		t.Helper()
		got, err := allowedAlgorithmsUnder(resp, inventory, "tenant-a", nil, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseImageLayerKeyWrap) {
				return u
			}
		}
		t.Fatal("no image-layer-key-wrap use")
		return types.AllowedUse{}
	}
	u := imageUse(inventoryOf(resp))
	assert.NotContains(t, u.Allowed, string(types.WrapAES256KWP), "no declared key wraps an image layer key")
	assert.Empty(t, u.Default)

	u = imageUse(inventoryOf(resp, &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmAES), Bits: 256}))
	assert.Contains(t, u.Allowed, string(types.WrapAES256KWP))
	assert.Equal(t, string(types.WrapAES256KWP), u.Default)
}

// TestAlgorithms_IPsecDefaultIsTheHybridExchange: discovery names P-384
// with ML-KEM-768 as the one default of the IPsec key exchange, also where
// the hybrid class is required, and only where both are supported.
func TestAlgorithms_IPsecDefaultIsTheHybridExchange(t *testing.T) {
	const pair = "P-384+ML-KEM-768"
	exchange := func(op *cryptoagility.Policy, kems ...types.AlgorithmInfo) types.AllowedUse {
		t.Helper()
		got, err := allowedAlgorithms(&types.AlgorithmsResponse{
			Signing:          []types.AlgorithmInfo{{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP384)}}},
			KeyEncapsulation: kems,
		}, "tenant-a", op, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseIPsecKeyExchange) {
				return u
			}
		}
		t.Fatal("no ipsec-key-exchange use")
		return types.AllowedUse{}
	}
	kem := types.AlgorithmInfo{Algorithm: string(types.QuantumAlgorithmMLKEM768), PostQuantum: true}
	hybrid := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseIPsecKeyExchange, RequiredClass: cryptoagility.ClassHybrid}}}

	u := exchange(nil, kem)
	assert.Equal(t, pair, u.Default)
	assert.Equal(t, []string{string(types.QuantumAlgorithmMLKEM768), string(types.CurveP384), pair}, u.Allowed)
	u = exchange(hybrid, kem)
	assert.Equal(t, pair, u.Default)
	assert.Equal(t, []string{pair}, u.Allowed)
	u = exchange(hybrid)
	assert.Empty(t, u.Default, "no ML-KEM-768, no pair")
	assert.Empty(t, u.Allowed)
}

// TestAlgorithms_GCPKMSOffersItsTemplatesOnly: a Cloud KMS key signs with
// the one scheme it was created as, so an inventory of GCP KMS alone offers
// no RSA-PSS and no other hash for a key's signature, whatever name the
// backend is registered under.
func TestAlgorithms_GCPKMSOffersItsTemplatesOnly(t *testing.T) {
	declared := types.Capabilities{Keys: true, KeyAlgorithms: types.KeyAlgorithms{
		RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096},
		ECDSACurves: []string{string(types.CurveP256), string(types.CurveP384)},
	}}
	signatures := func(resp *types.AlgorithmsResponse) []string {
		got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseKeyServiceSignature) {
				return u.Allowed
			}
		}
		return nil
	}
	want := []string{string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384), string(types.SigSHA256WithRSA)}
	gcp := map[string]types.Capabilities{"gcpkms": declared}
	assert.Equal(t, want, signatures(BuildAlgorithmsResponse([]BackendType{BackendGCPKMS}, stubCapabilities(gcp))))

	named := map[string]types.Capabilities{"cloud": declared}
	assert.Equal(t, want, signatures(buildAlgorithms([]BackendType{"cloud"}, stubCapabilities(named),
		func(string) types.BackendType { return types.BackendTypeGCPKMS })), "registered under another name")

	software := map[string]types.Capabilities{"gcpkms": declared, "software": declared}
	assert.Contains(t, signatures(BuildAlgorithmsResponse([]BackendType{BackendGCPKMS, BackendSoftware}, stubCapabilities(software))),
		string(types.SigSHA256WithRSAPSS), "another backend signs PSS")

	e := newPolicyEnforcer(t)
	resp, _ := e.svc.discoverAlgorithms()
	assert.Contains(t, resp.Signatures, string(types.SigSHA256WithRSAPSS), "the software backend")
	e.svc.backends["software"] = gcpBackend{e.svc.backends["software"]}
	resp, _ = e.svc.discoverAlgorithms()
	assert.NotContains(t, resp.Signatures, string(types.SigSHA256WithRSAPSS),
		"the service goes by the backend's provider, not its name")
}

// TestAlgorithms_KeyServiceDefaultIsWhatAnOmittedHashSigns: the default
// discovery names for key-service-signature is the signature the service
// makes with the declared key when a request names no hash.
func TestAlgorithms_KeyServiceDefaultIsWhatAnOmittedHashSigns(t *testing.T) {
	allow := func(names ...types.SignatureAlgorithmName) *cryptoagility.Policy {
		up := cryptoagility.UsePolicy{Use: cryptoagility.UseKeyServiceSignature}
		for _, n := range names {
			up.Allowed = append(up.Allowed, cryptoagility.Name(n))
		}
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
	}
	p384 := &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}}
	rsa := &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: types.RSAKeySize3072}}
	ecKeys := types.KeyAlgorithms{ECDSACurves: []string{string(types.CurveP384)}}
	rsaKeys := types.KeyAlgorithms{RSAKeySizes: []int{types.RSAKeySize3072}}
	software := newPolicyEnforcer(t).svc.backends["software"]
	for name, c := range map[string]struct {
		backend  Backend
		key      *types.KeyAttributes
		declared types.KeyAlgorithms
		pss      bool
		operator *cryptoagility.Policy
		want     types.SignatureAlgorithmName
	}{
		"P-384": {backend: software, key: p384, declared: ecKeys, want: types.SigECDSAWithSHA256},
		"P-384, all allowed": {backend: software, key: p384, declared: ecKeys,
			operator: allow(types.SigECDSAWithSHA512, types.SigECDSAWithSHA384, types.SigECDSAWithSHA256), want: types.SigECDSAWithSHA256},
		"P-384 without SHA-256": {backend: software, key: p384, declared: ecKeys,
			operator: allow(types.SigECDSAWithSHA512, types.SigECDSAWithSHA384), want: types.SigECDSAWithSHA384},
		"P-384 on GCP KMS": {backend: gcpBackend{software}, key: p384, declared: ecKeys, want: types.SigECDSAWithSHA384},
		"RSA":              {backend: software, key: rsa, declared: rsaKeys, want: types.SigSHA256WithRSA},
		"RSA-PSS": {backend: software, key: rsa, declared: rsaKeys, pss: true,
			operator: allow(types.SigSHA512WithRSAPSS, types.SigSHA256WithRSAPSS), want: types.SigSHA256WithRSAPSS},
		"RSA-PSS without SHA-256": {backend: software, key: rsa, declared: rsaKeys, pss: true,
			operator: allow(types.SigSHA512WithRSAPSS), want: types.SigSHA512WithRSAPSS},
	} {
		h, ok := defaultSignatureHash(c.backend, c.key, c.pss, c.operator, nil)
		require.True(t, ok, name)
		assert.Equal(t, cryptoagility.Name(c.want), signatureName(c.key, h, c.pss), "%s: the service", name)

		resp := buildAlgorithms([]BackendType{"b"}, stubCapabilities(map[string]types.Capabilities{"b": {Keys: true, KeyAlgorithms: c.declared}}),
			func(string) types.BackendType { return backendType(c.backend) })
		got, err := allowedAlgorithms(resp, "tenant-a", c.operator, nil, nil, nil)
		require.NoError(t, err, name)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseKeyServiceSignature) {
				assert.Equal(t, string(c.want), u.Default, "%s: discovery", name)
			}
		}
	}
}

func TestAlgorithms_LogDefaultIsWhatTheLogSignerProduces(t *testing.T) {
	// The backends declare every signer key shape the cases use.
	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{
			string(types.CurveP256), string(types.CurveP384), string(types.CurveP521)}},
		{Algorithm: types.AlgorithmRSA.String(), KeySizes: []int{3072}},
	}, Signatures: []string{
		string(types.SigEd25519), string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
		string(types.SigECDSAWithSHA512), string(types.SigSHA256WithRSA), string(types.SigSHA256WithRSAPSS),
		string(types.SigSHA384WithRSA)}}
	for _, c := range []struct {
		desc     string
		key      *cryptoagility.Key
		logWant  string
		certWant string
	}{
		{"P-256", &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP256)},
			string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA256)},
		{"P-384", &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP384)},
			"", string(types.SigECDSAWithSHA384)},
		{"P-521", &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP521)},
			"", string(types.SigECDSAWithSHA512)},
		{"RSA-3072", &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: 3072},
			"", string(types.SigSHA256WithRSA)},
	} {
		got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, c.key, c.key)
		require.NoError(t, err)
		byUse := make(map[string]string)
		for _, u := range got.Uses {
			byUse[u.Use] = u.Default
		}
		assert.Equal(t, c.logWant, byUse[string(cryptoagility.UseTransparencyLogSignature)], "%s: log default", c.desc)
		assert.Equal(t, c.certWant, byUse[string(cryptoagility.UseCertificateIssuerSignature)], "%s: certificate default", c.desc)
	}
}

// TestAlgorithms_KeyDerivedUsesListWhatTheirSignerProduces: the allowed
// set of a key-derived use holds only the supported signatures its own
// signer can produce under some key: the log head signer Ed25519 and ECDSA
// with SHA-256, the certificate issuer the selection pkg/ca makes for each
// key kind; never RSA-PSS, ML-DSA or another inventory name.
func TestAlgorithms_KeyDerivedUsesListWhatTheirSignerProduces(t *testing.T) {
	resp := &types.AlgorithmsResponse{Signatures: []string{
		string(types.SigEd25519), string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
		string(types.SigECDSAWithSHA512), string(types.SigSHA256WithRSA), string(types.SigSHA256WithRSAPSS),
		string(types.SigSHA384WithRSA), string(types.QuantumAlgorithmMLDSA87)},
		Signing: []types.AlgorithmInfo{
			{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{
				string(types.CurveP256), string(types.CurveP384), string(types.CurveP521)}},
			{Algorithm: types.AlgorithmEd25519.String()},
			{Algorithm: types.AlgorithmRSA.String(), KeySizes: []int{types.RSAKeySize3072}},
		}}
	got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, nil, nil)
	require.NoError(t, err)
	byUse := make(map[string][]string)
	for _, u := range got.Uses {
		byUse[u.Use] = u.Allowed
	}
	assert.Equal(t, []string{string(types.SigECDSAWithSHA256), string(types.SigEd25519)},
		byUse[string(cryptoagility.UseTransparencyLogSignature)], "log head signer")
	assert.Equal(t, []string{string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
		string(types.SigECDSAWithSHA512), string(types.SigEd25519), string(types.SigSHA256WithRSA)},
		byUse[string(cryptoagility.UseCertificateIssuerSignature)], "certificate issuer")
	assert.Contains(t, byUse[string(cryptoagility.UseKeyServiceSignature)], string(types.SigSHA256WithRSAPSS),
		"a use whose default is a name keeps the whole inventory")
}

// TestAlgorithms_IssuerSignaturesFollowTheDeclaredKeys: pkg/ca holds the
// CA key on a configured backend, so the certificate-issuer set lists only
// the signature the issuer selects for a key shape a backend declares,
// admitted by the policies under that key: a backend declaring only P-256
// gives ECDSA with SHA-256 alone, and an RSA signature meets a 128-bit
// minimum only when a backend declares a modulus that reaches it.
func TestAlgorithms_IssuerSignaturesFollowTheDeclaredKeys(t *testing.T) {
	sigs := []string{string(types.SigEd25519), string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
		string(types.SigECDSAWithSHA512), string(types.SigSHA256WithRSA)}
	issuer := func(op *cryptoagility.Policy, signing ...types.AlgorithmInfo) []string {
		got, err := allowedAlgorithms(&types.AlgorithmsResponse{Signatures: sigs, Signing: signing}, "tenant-a", op, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseCertificateIssuerSignature) {
				return u.Allowed
			}
		}
		return nil
	}
	p256 := types.AlgorithmInfo{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256)}}
	assert.Equal(t, []string{string(types.SigECDSAWithSHA256)}, issuer(nil, p256), "P-256 only")

	op := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseCertificateIssuerSignature, MinStrength: 128}}}
	rsa := func(bits ...int) types.AlgorithmInfo {
		return types.AlgorithmInfo{Algorithm: types.AlgorithmRSA.String(), KeySizes: bits}
	}
	assert.Empty(t, issuer(op, rsa(types.RSAKeySize2048)), "RSA 2048 does not reach 128 bits")
	assert.Equal(t, []string{string(types.SigSHA256WithRSA)}, issuer(op, rsa(types.RSAKeySize2048, types.RSAKeySize3072)),
		"RSA 3072 reaches 128 bits")
	op.Uses[0].MinStrength = 192
	p384 := types.AlgorithmInfo{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256), string(types.CurveP384)}}
	assert.Equal(t, []string{string(types.SigECDSAWithSHA384)}, issuer(op, p384), "192 bits: the P-384 selection alone")
}

func TestAlgorithms_LogSignaturesFollowTheDeclaredKeys(t *testing.T) {
	sigs := []string{string(types.SigEd25519), string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
		string(types.SigECDSAWithSHA512), string(types.SigSHA256WithRSA)}
	logUse := func(signing ...types.AlgorithmInfo) []string {
		got, err := allowedAlgorithms(&types.AlgorithmsResponse{Signatures: sigs, Signing: signing}, "tenant-a", nil, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseTransparencyLogSignature) {
				return u.Allowed
			}
		}
		return nil
	}
	ecdsa := func(curves ...types.EllipticCurve) types.AlgorithmInfo {
		names := make([]string, 0, len(curves))
		for _, c := range curves {
			names = append(names, string(c))
		}
		return types.AlgorithmInfo{Algorithm: types.AlgorithmECDSA.String(), Curves: names}
	}
	ed25519 := types.AlgorithmInfo{Algorithm: types.AlgorithmEd25519.String()}
	rsa := types.AlgorithmInfo{Algorithm: types.AlgorithmRSA.String(), KeySizes: []int{types.RSAKeySize3072}}
	assert.Empty(t, logUse(ecdsa(types.CurveP384)), "the log head signer takes no P-384 key")
	assert.Empty(t, logUse(ecdsa(types.CurveP384, types.CurveP521), rsa), "nor a P-521 or an RSA key")
	assert.Equal(t, []string{string(types.SigECDSAWithSHA256)}, logUse(ecdsa(types.CurveP256, types.CurveP384)), "P-256")
	assert.Equal(t, []string{string(types.SigEd25519)}, logUse(ed25519, rsa), "Ed25519")
}

// TestAlgorithms_TokenSignaturesNeedADeclaredKey: the service-account token
// use offers only a signature a declared key can make, and an ECDSA token
// signature only on the curve its JOSE name fixes (ES256 on P-256).
func TestAlgorithms_TokenSignaturesNeedADeclaredKey(t *testing.T) {
	sigs := []string{string(types.SigEd25519), string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
		string(types.SigECDSAWithSHA512), string(types.SigSHA256WithRSA)}
	tokenUse := func(signing ...types.AlgorithmInfo) types.AllowedUse {
		got, err := allowedAlgorithms(&types.AlgorithmsResponse{Signatures: sigs, Signing: signing}, "tenant-a", nil, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseServiceAccountToken) {
				return u
			}
		}
		return types.AllowedUse{}
	}
	p384 := types.AlgorithmInfo{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP384)}}
	u := tokenUse(p384)
	assert.Equal(t, []string{string(types.SigECDSAWithSHA384)}, u.Allowed, "a P-384 key makes ES384 only")
	assert.NotEqual(t, string(types.SigECDSAWithSHA256), u.Default, "ES256 needs a P-256 key")
	ed25519 := types.AlgorithmInfo{Algorithm: types.AlgorithmEd25519.String()}
	assert.Empty(t, tokenUse(ed25519).Allowed, "the token signer takes no Ed25519 key, and no other key is declared")
	p256 := types.AlgorithmInfo{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP256)}}
	u = tokenUse(p256)
	assert.Equal(t, []string{string(types.SigECDSAWithSHA256)}, u.Allowed)
	assert.Equal(t, string(types.SigECDSAWithSHA256), u.Default)
}

func TestAlgorithms_KeyDerivedDefaultIsInTheAllowedList(t *testing.T) {
	// The serving instance's backends declare only P-384; a CA key of
	// another shape gives no default outside the advertised Allowed list.
	resp := &types.AlgorithmsResponse{
		Signing: []types.AlgorithmInfo{{Algorithm: types.AlgorithmECDSA.String(), Curves: []string{string(types.CurveP384)}}},
		Signatures: []string{string(types.SigEd25519), string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
			string(types.SigSHA256WithRSA)}}
	for _, signer := range []*cryptoagility.Key{
		{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP256)},
		{Algorithm: cryptoagility.Name(types.AlgorithmEd25519)},
		{Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: types.RSAKeySize3072},
		{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP384)},
	} {
		got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, signer, signer)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if cryptoagility.Use(u.Use).DefaultSource() != cryptoagility.DefaultFromKey || u.Default == "" {
				continue
			}
			assert.Contains(t, u.Allowed, u.Default, "%s under %s %s", u.Use, signer.Algorithm, signer.Curve)
		}
	}
	p256CA := &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP256)}
	got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, p256CA, p256CA)
	require.NoError(t, err)
	for _, u := range got.Uses {
		switch u.Use {
		case string(cryptoagility.UseCertificateIssuerSignature):
			// The CA signs with its own key wherever it is held (a tenant
			// KMS outside the backends): its signature is listed and is
			// the default (finding 7 of #3319 round 16).
			assert.Equal(t, string(types.SigECDSAWithSHA256), u.Default, "the P-256 CA key's own signature")
			assert.Equal(t, []string{string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384)}, u.Allowed)
		case string(cryptoagility.UseTransparencyLogSignature):
			assert.Empty(t, u.Default, "an undeclared P-256 log key: no default")
		}
	}
}

// TestAlgorithms_CertificateDefaultIsTheIssuerSelectionOrNone: the
// certificate-issuer default is the one signature pkg/ca signs with for
// the CA key, never another name the inventory or the policy admits; when
// a policy excludes that name the use has no default.
func TestAlgorithms_CertificateDefaultIsTheIssuerSelectionOrNone(t *testing.T) {
	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: types.AlgorithmRSA.String(), KeySizes: []int{3072}},
	}, Signatures: []string{
		string(types.SigSHA256WithRSA), string(types.SigSHA256WithRSAPSS), string(types.SigSHA384WithRSA),
		string(types.SigSHA512WithRSA)}}
	rsaKey := &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: 3072}
	certDefault := func(op *cryptoagility.Policy) string {
		got, err := allowedAlgorithms(resp, "tenant-a", op, nil, rsaKey, rsaKey)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseCertificateIssuerSignature) {
				return u.Default
			}
		}
		return ""
	}
	assert.Equal(t, string(types.SigSHA256WithRSA), certDefault(nil), "no policy: the issuer's selection")
	op := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use:     cryptoagility.UseCertificateIssuerSignature,
		Allowed: []cryptoagility.Name{cryptoagility.Name(types.SigSHA384WithRSA), cryptoagility.Name(types.SigSHA512WithRSA)},
	}}}
	assert.Empty(t, certDefault(op), "the policy excludes the issuer's selection: no other name is reported")
}

// TestAlgorithms_LUKS2UsesListTheImplementedValues: discovery lists the
// LUKS2 header values pkg/luks implements for each LUKS2 use (less a KDF
// outside the FIPS module in FIPS mode), filtered by the policies, and a
// retired format default is not reported as the default.
// formatResponse is a discovery response carrying only the LUKS2 and
// ocicrypt format lists BuildAlgorithmsResponse publishes, the inventory the
// format uses' allowed sets are drawn from.
func formatResponse() *types.AlgorithmsResponse {
	return &types.AlgorithmsResponse{
		LUKS2Ciphers:    formatNames(cryptoagility.KindLUKS2Cipher),
		LUKS2KeySizes:   formatNames(cryptoagility.KindLUKS2KeySize),
		LUKS2KDFs:       formatNames(cryptoagility.KindLUKS2KDF),
		LUKS2Integrity:  formatNames(cryptoagility.KindLUKS2Integrity),
		OCICryptCiphers: implementedOCICryptCiphers(),
	}
}

// luks2CiphersAndModes are the LUKS2 ciphers and integrity modes discovery
// lists: in FIPS 140-3 mode without "aead" and its cipher.
func luks2CiphersAndModes() (ciphers, modes []string) {
	if fips140.Enabled() {
		return []string{"aes-cbc-essiv:sha256", "aes-xts-plain64"},
			[]string{"hmac(sha256)", "hmac(sha512)", "none"}
	}
	return []string{"aes-cbc-essiv:sha256", "aes-gcm-random", "aes-xts-plain64"},
		[]string{"aead", "hmac(sha256)", "hmac(sha512)", "none"}
}

// assertFormatKinds asserts a discovery response lists the five format
// kinds, without Argon2, "aead" and its cipher in FIPS 140-3 mode
// (go-luks2 refuses them there).
func assertFormatKinds(t *testing.T, resp *types.AlgorithmsResponse) {
	t.Helper()
	ciphers, modes := luks2CiphersAndModes()
	assert.Equal(t, ciphers, resp.LUKS2Ciphers)
	assert.Equal(t, []string{"256", "512"}, resp.LUKS2KeySizes)
	assert.Equal(t, modes, resp.LUKS2Integrity)
	assert.Empty(t, resp.OCICryptCiphers, "no image-layer encryption implementation publishes an ocicrypt cipher")
	kdfs := []string{"argon2i", "argon2id", "pbkdf2"}
	if fips140.Enabled() {
		kdfs = []string{"pbkdf2"}
	}
	assert.Equal(t, kdfs, resp.LUKS2KDFs)
}

// TestAlgorithms_DiscoveryListsTheFormatKinds: anonymous discovery publishes
// the LUKS2 and ocicrypt values, so every allowed format name is in the
// published inventory (docs/SPEC.md crypto-agility).
func TestAlgorithms_DiscoveryListsTheFormatKinds(t *testing.T) {
	resp := BuildAlgorithmsResponse(nil, stubCapabilities(nil))
	assertFormatKinds(t, resp)

	got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, nil, nil)
	require.NoError(t, err)
	published := supportedSet(resp)
	for _, u := range got.Uses {
		for _, name := range u.Allowed {
			assert.True(t, published.Contains(cryptoagility.Name(name)), "use %s allows %q, absent from discovery", u.Use, name)
		}
	}
}

// TestAlgorithms_DiscoveryFormatKindsFIPSDropsArgon2: in FIPS 140-3 mode
// discovery lists pbkdf2 as the only LUKS2 KDF.
func TestAlgorithms_DiscoveryFormatKindsFIPSDropsArgon2(t *testing.T) {
	if !runUnderFIPS140(t, "on") {
		return
	}
	resp := BuildAlgorithmsResponse(nil, stubCapabilities(nil))
	assertFormatKinds(t, resp)
	assert.Equal(t, []string{"pbkdf2"}, resp.LUKS2KDFs)
}

// TestAlgorithms_NoImageLayerCipherWithoutAnImplementation: the build has
// no ocicrypt layer-encryption path, so discovery publishes no ocicrypt
// cipher and the image-layer use neither allows a name nor reports a
// default, while the identifier stays parseable for a policy (finding 9
// of #3319 round 15).
func TestAlgorithms_NoImageLayerCipherWithoutAnImplementation(t *testing.T) {
	resp := BuildAlgorithmsResponse(nil, stubCapabilities(nil))
	assert.Empty(t, resp.OCICryptCiphers)
	got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, nil, nil)
	require.NoError(t, err)
	for _, u := range got.Uses {
		if u.Use == string(cryptoagility.UseImageLayerCipher) {
			assert.Empty(t, u.Allowed)
			assert.Empty(t, u.Default)
		}
	}
	name, err := cryptoagility.ParseName(cryptoagility.KindOCICryptCipher, "AES_256_CTR_HMAC_SHA256")
	require.NoError(t, err, "the identifier still parses")
	assert.Equal(t, cryptoagility.Name("AES_256_CTR_HMAC_SHA256"), name)
}

func TestAlgorithms_LUKS2UsesListTheImplementedValues(t *testing.T) {
	byUse := func(op *cryptoagility.Policy) map[string]types.AllowedUse {
		got, err := allowedAlgorithms(formatResponse(), "tenant-a", op, nil, nil, nil)
		require.NoError(t, err)
		out := make(map[string]types.AllowedUse)
		for _, u := range got.Uses {
			out[u.Use] = u
		}
		return out
	}
	uses := byUse(nil)
	ciphers, modes := luks2CiphersAndModes()
	assert.Equal(t, ciphers, uses[string(cryptoagility.UseLUKS2Cipher)].Allowed)
	assert.Equal(t, "aes-xts-plain64", uses[string(cryptoagility.UseLUKS2Cipher)].Default)
	assert.Equal(t, []string{"256", "512"}, uses[string(cryptoagility.UseLUKS2KeySize)].Allowed)
	assert.Equal(t, modes, uses[string(cryptoagility.UseLUKS2Integrity)].Allowed)
	assert.Equal(t, "none", uses[string(cryptoagility.UseLUKS2Integrity)].Default)
	kdfs := []string{"argon2i", "argon2id", "pbkdf2"}
	if fips140.Enabled() {
		kdfs = []string{"pbkdf2"}
	}
	assert.Equal(t, kdfs, uses[string(cryptoagility.UseLUKS2KDF)].Allowed)
	// The key size and KDF defaults are the values go-luks2 writes.
	assert.Equal(t, "512", uses[string(cryptoagility.UseLUKS2KeySize)].Default)
	kdfDefault := "argon2id"
	if fips140.Enabled() {
		kdfDefault = "pbkdf2"
	}
	assert.Equal(t, kdfDefault, uses[string(cryptoagility.UseLUKS2KDF)].Default)

	retired := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseLUKS2Cipher, Retired: []cryptoagility.Retirement{{Name: "aes-xts-plain64"}}}}}
	cipher := byUse(retired)[string(cryptoagility.UseLUKS2Cipher)]
	assert.NotContains(t, cipher.Allowed, "aes-xts-plain64")
	assert.Equal(t, "aes-cbc-essiv:sha256", cipher.Default, "a retired format default is not the default")
}

// TestAlgorithms_LUKS2CipherGoesWithTheIntegrityMode: discovery lists a
// cipher only with a mode go-luks2 formats it with, and a mode only with
// such a cipher. The integrity default is "none"; where the policies refuse
// it no default is reported, since a volume gets a mode only when the caller
// names it.
func TestAlgorithms_LUKS2CipherGoesWithTheIntegrityMode(t *testing.T) {
	allow := func(use cryptoagility.Use, names ...cryptoagility.Name) cryptoagility.UsePolicy {
		return cryptoagility.UsePolicy{Use: use, Allowed: names}
	}
	hmacs := []string{"hmac(sha256)", "hmac(sha512)"}
	xts, cbc, gcm := "aes-xts-plain64", "aes-cbc-essiv:sha256", "aes-gcm-random"
	for name, tc := range map[string]struct {
		uses                       []cryptoagility.UsePolicy
		ciphers, modes             []string
		cipherDefault, modeDefault string
		notFIPS                    bool
	}{
		"mode none": {
			uses:    []cryptoagility.UsePolicy{allow(cryptoagility.UseLUKS2Integrity, "none")},
			ciphers: []string{cbc, xts}, modes: []string{"none"}, cipherDefault: xts, modeDefault: "none",
		},
		"an HMAC mode": {
			uses:    []cryptoagility.UsePolicy{allow(cryptoagility.UseLUKS2Integrity, "hmac(sha256)", "hmac(sha512)")},
			ciphers: []string{xts}, modes: hmacs,
		},
		"an HMAC mode without its cipher": {
			uses: []cryptoagility.UsePolicy{
				allow(cryptoagility.UseLUKS2Integrity, "hmac(sha256)"),
				allow(cryptoagility.UseLUKS2Cipher, "aes-cbc-essiv:sha256"),
			},
			ciphers: []string{}, modes: []string{},
		},
		"mode aead": {
			uses:    []cryptoagility.UsePolicy{allow(cryptoagility.UseLUKS2Integrity, "aead")},
			ciphers: []string{gcm}, modes: []string{"aead"}, notFIPS: true,
		},
		"cipher aes-gcm-random": {
			uses:    []cryptoagility.UsePolicy{allow(cryptoagility.UseLUKS2Cipher, "aes-gcm-random")},
			ciphers: []string{gcm}, modes: []string{"aead"}, notFIPS: true,
		},
		"the GCM cipher is no default beside none": {
			uses: []cryptoagility.UsePolicy{
				allow(cryptoagility.UseLUKS2Cipher, "aes-gcm-random", "aes-xts-plain64"),
				allow(cryptoagility.UseLUKS2KeySize, "256"),
			},
			ciphers: []string{gcm, xts}, modes: []string{"aead", "hmac(sha256)", "hmac(sha512)", "none"},
			cipherDefault: xts, modeDefault: "none", notFIPS: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := allowedAlgorithms(formatResponse(), "tenant-a", &cryptoagility.Policy{Uses: tc.uses}, nil, nil, nil)
			require.NoError(t, err)
			if tc.notFIPS && fips140.Enabled() {
				tc.ciphers = slices.DeleteFunc(slices.Clone(tc.ciphers), func(n string) bool { return n == gcm })
				tc.modes = slices.DeleteFunc(slices.Clone(tc.modes), func(n string) bool { return n == "aead" })
				if len(tc.ciphers) == 0 {
					tc.modes = []string{}
				}
			}
			for _, u := range got.Uses {
				switch cryptoagility.Use(u.Use) {
				case cryptoagility.UseLUKS2Cipher:
					assert.Equal(t, tc.ciphers, u.Allowed)
					assert.Equal(t, tc.cipherDefault, u.Default)
				case cryptoagility.UseLUKS2Integrity:
					assert.Equal(t, tc.modes, u.Allowed)
					assert.Equal(t, tc.modeDefault, u.Default)
				}
			}
		})
	}
}

// TestAlgorithms_LUKS2CipherAndKeySizeDefaultsAreCompatible: the cipher
// and key size defaults are resolved together, so the advertised pair can
// be formatted: aes-cbc-essiv:sha256 takes only a 256-bit key, and with
// no key size the cipher takes neither default is reported.
func TestAlgorithms_LUKS2CipherAndKeySizeDefaultsAreCompatible(t *testing.T) {
	defaults := func(op, tn *cryptoagility.Policy) (string, string) {
		got, err := allowedAlgorithms(formatResponse(), "tenant-a", op, tn, nil, nil)
		require.NoError(t, err)
		var cipher, size string
		for _, u := range got.Uses {
			switch cryptoagility.Use(u.Use) {
			case cryptoagility.UseLUKS2Cipher:
				cipher = u.Default
			case cryptoagility.UseLUKS2KeySize:
				size = u.Default
			}
		}
		return cipher, size
	}
	cipher, size := defaults(nil, nil)
	assert.Equal(t, "aes-xts-plain64", cipher)
	assert.Equal(t, "512", size)

	retired := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseLUKS2Cipher, Retired: []cryptoagility.Retirement{{Name: "aes-xts-plain64"}}}}}
	cipher, size = defaults(retired, nil)
	assert.Equal(t, "aes-cbc-essiv:sha256", cipher)
	assert.Equal(t, "256", size, "aes-cbc-essiv:sha256 takes a 256-bit key")

	no256 := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseLUKS2KeySize, Retired: []cryptoagility.Retirement{{Name: "256"}}}}}
	cipher, size = defaults(retired, no256)
	assert.Empty(t, cipher, "no allowed key size fits the only allowed cipher")
	assert.Empty(t, size)

	// AES-XTS is as strong as its key size: a 192-bit minimum on both the
	// cipher and the key size keeps AES-XTS with its 512-bit key (256
	// bits), and a cipher minimum the only allowed key size cannot reach
	// with AES-XTS switches to aes-cbc-essiv:sha256, which reaches it with
	// that key size, and reports no pair when that cipher is retired too.
	strong := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseLUKS2Cipher, MinStrength: 192},
		{Use: cryptoagility.UseLUKS2KeySize, MinStrength: 192}}}
	cipher, size = defaults(strong, nil)
	assert.Equal(t, "aes-xts-plain64", cipher)
	assert.Equal(t, "512", size)
	cipherOnly := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseLUKS2Cipher, MinStrength: 192}}}
	only256 := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseLUKS2KeySize, Allowed: []cryptoagility.Name{"256"}}}}
	cipher, size = defaults(cipherOnly, only256)
	assert.Equal(t, "aes-cbc-essiv:sha256", cipher, "AES-XTS with a 256-bit key is 128 bits, under the cipher minimum")
	assert.Equal(t, "256", size)
	noESSIV := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseLUKS2Cipher, MinStrength: 192, Retired: []cryptoagility.Retirement{{Name: "aes-cbc-essiv:sha256"}}}}}
	cipher, size = defaults(noESSIV, only256)
	assert.Empty(t, cipher, "no allowed cipher reaches the minimum with a 256-bit key")
	assert.Empty(t, size)
	assert.Equal(t, 256, luks2PairStrength("aes-xts-plain64", "512"))
	assert.Equal(t, 128, luks2PairStrength("aes-xts-plain64", "256"))
	assert.Equal(t, 256, luks2PairStrength("aes-cbc-essiv:sha256", "256"))
	assert.Equal(t, 256, luks2PairStrength("aes-gcm-random", "256"))
}

// With no permitted key size the cipher default cannot format a volume,
// nor the key size default with no permitted cipher: neither is reported.
func TestAlgorithms_LUKS2NoDefaultWithoutAPermittedPartner(t *testing.T) {
	luks2 := func(op, tn *cryptoagility.Policy) (cipher, size types.AllowedUse) {
		got, err := allowedAlgorithms(formatResponse(), "tenant-a", op, tn, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			switch cryptoagility.Use(u.Use) {
			case cryptoagility.UseLUKS2Cipher:
				cipher = u
			case cryptoagility.UseLUKS2KeySize:
				size = u
			}
		}
		return cipher, size
	}
	retire := func(use cryptoagility.Use, names ...cryptoagility.Name) *cryptoagility.Policy {
		up := cryptoagility.UsePolicy{Use: use}
		for _, n := range names {
			up.Retired = append(up.Retired, cryptoagility.Retirement{Name: n})
		}
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
	}
	cipher, size := luks2(retire(cryptoagility.UseLUKS2KeySize, "256"), retire(cryptoagility.UseLUKS2KeySize, "512"))
	require.Empty(t, size.Allowed, "every key size retired")
	assert.Empty(t, cipher.Default, "no key size to format the cipher with")
	assert.Empty(t, size.Default)

	cipher, size = luks2(retire(cryptoagility.UseLUKS2Cipher, "aes-xts-plain64"),
		retire(cryptoagility.UseLUKS2Cipher, "aes-cbc-essiv:sha256", "aes-gcm-random"))
	require.Empty(t, cipher.Allowed, "every cipher retired")
	assert.Empty(t, cipher.Default)
	assert.Empty(t, size.Default, "no cipher to format the key size with")
}

// With only aes-cbc-essiv:sha256 and only a 512-bit key permitted no pair
// can be formatted (the cipher takes a 256-bit key alone): neither list
// advertises a value and neither default is reported (finding 8 of #3319
// round 15).
func TestAlgorithms_LUKS2ListsOnlyCompatiblePairs(t *testing.T) {
	luks2 := func(op, tn *cryptoagility.Policy) (cipher, size types.AllowedUse) {
		got, err := allowedAlgorithms(formatResponse(), "tenant-a", op, tn, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			switch cryptoagility.Use(u.Use) {
			case cryptoagility.UseLUKS2Cipher:
				cipher = u
			case cryptoagility.UseLUKS2KeySize:
				size = u
			}
		}
		return cipher, size
	}
	essivOnly := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseLUKS2Cipher, Allowed: []cryptoagility.Name{"aes-cbc-essiv:sha256"}}}}
	only512 := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
		Use: cryptoagility.UseLUKS2KeySize, Allowed: []cryptoagility.Name{"512"}}}}
	cipher, size := luks2(essivOnly, only512)
	assert.Empty(t, cipher.Allowed, "no permitted key size formats the cipher")
	assert.Empty(t, size.Allowed, "no permitted cipher takes the key size")
	assert.Empty(t, cipher.Default)
	assert.Empty(t, size.Default)

	cipher, size = luks2(essivOnly, nil)
	assert.Equal(t, []string{"aes-cbc-essiv:sha256"}, cipher.Allowed)
	assert.Equal(t, []string{"256"}, size.Allowed, "only the key size the cipher takes")
	assert.Equal(t, "aes-cbc-essiv:sha256", cipher.Default)
	assert.Equal(t, "256", size.Default)
}

// The unit certificate key and curve defaults are one key both uses admit:
// with P-256 and P-384 declared and a 192-bit minimum on the key, ECDSA
// stays the key default on P-384, not on the curve's own default P-256,
// which Allowed refuses for that key.
func TestAlgorithms_CertificateKeyAndCurveDefaultsAreOneKey(t *testing.T) {
	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{{
		Algorithm: string(types.AlgorithmECDSA),
		Curves:    []string{string(types.CurveP256), string(types.CurveP384)}, Backends: []string{"tpm2"},
	}}}
	defaults := func(op *cryptoagility.Policy) (string, string) {
		got, err := allowedAlgorithms(resp, "tenant-a", op, nil, nil, nil)
		require.NoError(t, err)
		var alg, curve string
		for _, u := range got.Uses {
			switch cryptoagility.Use(u.Use) {
			case cryptoagility.UseUnitCertificateKey:
				alg = u.Default
			case cryptoagility.UseUnitCertificateCurve:
				curve = u.Default
			}
		}
		return alg, curve
	}
	alg, curve := defaults(nil)
	assert.Equal(t, string(types.AlgorithmECDSA), alg)
	assert.Equal(t, string(types.CurveP256), curve)

	strong := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseUnitCertificateKey, MinStrength: 192}}}
	alg, curve = defaults(strong)
	assert.Equal(t, string(types.AlgorithmECDSA), alg)
	assert.Equal(t, string(types.CurveP384), curve)
	key := &cryptoagility.Key{Algorithm: cryptoagility.Name(alg), Curve: cryptoagility.Name(curve)}
	got, err := cryptoagility.Allowed(cryptoagility.UseUnitCertificateKey, cryptoagility.NewSet(cryptoagility.Name(alg)), strong, nil, key)
	require.NoError(t, err)
	assert.True(t, got.Contains(cryptoagility.Name(alg)), "the advertised key is one Allowed admits")

	// With P-384 refused as a curve no ECDSA key reaches the minimum: no
	// ECDSA/curve pair is advertised.
	noP384 := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
		{Use: cryptoagility.UseUnitCertificateKey, MinStrength: 192},
		{Use: cryptoagility.UseUnitCertificateCurve, Retired: []cryptoagility.Retirement{{Name: cryptoagility.Name(types.CurveP384)}}},
	}}
	alg, curve = defaults(noP384)
	if alg == string(types.AlgorithmECDSA) || alg == string(types.AlgorithmEd25519) {
		t.Fatalf("key default %s on curve %q, want no key on a refused or too weak curve", alg, curve)
	}
}

// A unit certificate key default that takes no curve reports no curve
// default (finding 8 of #3319 round 11), so RSA is never paired with an
// ECDSA curve: both when RSA is the key default as selected and when it
// replaces an on-curve default no allowed curve fits.
func TestAlgorithms_RSACertificateKeyHasNoCurveDefault(t *testing.T) {
	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: string(types.AlgorithmECDSA), Curves: []string{string(types.CurveP256)}, Backends: []string{"tpm2"}},
		{Algorithm: string(types.AlgorithmRSA), KeySizes: []int{types.RSAKeySize3072}, Backends: []string{"tpm2"}},
	}}
	rsaOnly := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseUnitCertificateKey,
		Allowed: []cryptoagility.Name{cryptoagility.Name(types.AlgorithmRSA)}}}}
	got, err := allowedAlgorithms(resp, "tenant-a", rsaOnly, nil, nil, nil)
	require.NoError(t, err)
	var alg, curve string
	for _, u := range got.Uses {
		switch cryptoagility.Use(u.Use) {
		case cryptoagility.UseUnitCertificateKey:
			alg = u.Default
		case cryptoagility.UseUnitCertificateCurve:
			curve = u.Default
		}
	}
	assert.Equal(t, string(types.AlgorithmRSA), alg)
	assert.Empty(t, curve, "an RSA key default reports no curve")

	// The fallback: the Ed25519 key default fits no allowed curve, so the
	// key default becomes RSA and the P-256 curve default goes with it.
	out := &types.AllowedAlgorithms{Uses: []types.AllowedUse{
		{Use: string(cryptoagility.UseUnitCertificateKey), Default: string(types.AlgorithmEd25519),
			Allowed: []string{string(types.AlgorithmEd25519), string(types.AlgorithmRSA)}},
		{Use: string(cryptoagility.UseUnitCertificateCurve), Default: string(types.CurveP256),
			Allowed: []string{string(types.CurveP256)}},
	}}
	compatibleCertificateDefaults(out, nil, nil)
	assert.Equal(t, string(types.AlgorithmRSA), out.Uses[0].Default)
	assert.Empty(t, out.Uses[1].Default, "the RSA fallback reports no curve")
}

// TestAlgorithms_NoCertificateKeyMeansNoCurveDefault: on a P-256-only
// backend with ECDSA retired for the unit certificate key no key default
// is reported, and so no curve default either (finding 9 of #3319 round
// 12).
func TestAlgorithms_NoCertificateKeyMeansNoCurveDefault(t *testing.T) {
	resp := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: string(types.AlgorithmECDSA), Curves: []string{string(types.CurveP256)}, Backends: []string{"tpm2"}},
	}}
	retired := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseUnitCertificateKey,
		Retired: []cryptoagility.Retirement{{Name: cryptoagility.Name(types.AlgorithmECDSA)}}}}}
	got, err := allowedAlgorithms(resp, "tenant-a", retired, nil, nil, nil)
	require.NoError(t, err)
	var alg, curve string
	for _, u := range got.Uses {
		switch cryptoagility.Use(u.Use) {
		case cryptoagility.UseUnitCertificateKey:
			alg = u.Default
		case cryptoagility.UseUnitCertificateCurve:
			curve = u.Default
		}
	}
	assert.Empty(t, alg, "no certificate key is allowed")
	assert.Empty(t, curve, "no certificate key reports no curve")
}

// TestAlgorithms_CertificateKeyDefaultIsASubjectKey: only a key the
// certificate profile certifies (ECDSA, RSA, Ed25519) is a unit
// certificate key default (finding 6 of #3319 round 13). An ML-KEM key
// declared beside a P-256 ECDSA key whose curve is retired is never the
// fallback, and an ML-KEM selection gives way to an allowed RSA key.
func TestAlgorithms_CertificateKeyDefaultIsASubjectKey(t *testing.T) {
	const mlkem = "ML-KEM-768"
	retiredCurve := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseUnitCertificateCurve,
		Retired: []cryptoagility.Retirement{{Name: cryptoagility.Name(types.CurveP256)}}}}}
	out := &types.AllowedAlgorithms{Uses: []types.AllowedUse{
		{Use: string(cryptoagility.UseUnitCertificateKey), Default: string(types.AlgorithmECDSA),
			Allowed: []string{string(types.AlgorithmECDSA), mlkem}},
		{Use: string(cryptoagility.UseUnitCertificateCurve), Default: string(types.CurveP256),
			Allowed: []string{string(types.CurveP256)}},
	}}
	compatibleCertificateDefaults(out, retiredCurve, nil)
	assert.Empty(t, out.Uses[0].Default, "ML-KEM is no certificate key default")
	assert.Empty(t, out.Uses[1].Default)

	out = &types.AllowedAlgorithms{Uses: []types.AllowedUse{
		{Use: string(cryptoagility.UseUnitCertificateKey), Default: mlkem,
			Allowed: []string{mlkem, string(types.AlgorithmRSA)}},
		{Use: string(cryptoagility.UseUnitCertificateCurve), Allowed: []string{string(types.CurveP256)}},
	}}
	compatibleCertificateDefaults(out, nil, nil)
	assert.Equal(t, string(types.AlgorithmRSA), out.Uses[0].Default)
	assert.Empty(t, out.Uses[1].Default)
}

// TestAlgorithms_CertificateKeyAllowedListsOnlySubjectKeys: an ML-KEM key a
// backend declares cannot sign a CSR or be certified by the unit
// certificate profile, so it is no unit-certificate-key a client may pick,
// and a curve no listed key fits is no unit-certificate-curve.
func TestAlgorithms_CertificateKeyAllowedListsOnlySubjectKeys(t *testing.T) {
	const mlkem = "ML-KEM-768"
	resp := &types.AlgorithmsResponse{
		Signing: []types.AlgorithmInfo{
			{Algorithm: string(types.AlgorithmECDSA), Curves: []string{string(types.CurveP256)}, Backends: []string{"tpm2"}},
			{Algorithm: string(types.AlgorithmRSA), KeySizes: []int{types.RSAKeySize3072}, Backends: []string{"tpm2"}},
		},
		KeyEncapsulation: []types.AlgorithmInfo{{Algorithm: mlkem, Backends: []string{"software"}}},
	}
	got, err := allowedAlgorithms(resp, "tenant-a", nil, nil, nil, nil)
	require.NoError(t, err)
	var keyAllowed, curveAllowed []string
	for _, u := range got.Uses {
		switch cryptoagility.Use(u.Use) {
		case cryptoagility.UseUnitCertificateKey:
			keyAllowed = u.Allowed
		case cryptoagility.UseUnitCertificateCurve:
			curveAllowed = u.Allowed
		}
	}
	assert.NotContains(t, keyAllowed, mlkem, "ML-KEM is no certificate subject key")
	assert.Contains(t, keyAllowed, string(types.AlgorithmECDSA))
	assert.Contains(t, keyAllowed, string(types.AlgorithmRSA))
	assert.Equal(t, []string{string(types.CurveP256)}, curveAllowed)

	// An RSA-only key list leaves no curve to publish.
	rsaOnly := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseUnitCertificateKey,
		Allowed: []cryptoagility.Name{cryptoagility.Name(types.AlgorithmRSA)}}}}
	got, err = allowedAlgorithms(resp, "tenant-a", rsaOnly, nil, nil, nil)
	require.NoError(t, err)
	for _, u := range got.Uses {
		switch cryptoagility.Use(u.Use) {
		case cryptoagility.UseUnitCertificateKey:
			assert.Equal(t, []string{string(types.AlgorithmRSA)}, u.Allowed)
		case cryptoagility.UseUnitCertificateCurve:
			assert.Empty(t, u.Allowed, "no listed key takes a curve")
		}
	}
}

// A service built with NewService, the embedded entry point, discovers
// from its own backends, not the process-wide service's: with no global
// service it still advertises its CA key's issuer signature and default.
func TestAlgorithms_NewServiceDiscoversFromItsOwnBackends(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	svc, err := NewService(&ServiceConfig{Backends: map[string]Backend{"software": newRealSoftwareBackend(t)}})
	require.NoError(t, err)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	svc.SetCA(&lockoutCA{cert: selfSignedCA(t, "Embedded Root", caKey)})

	got, err := svc.Algorithms(tenantCtx("tenant-a"))
	require.NoError(t, err)
	var ecdsaBackends []string
	for _, info := range got.Signing {
		if info.Algorithm == string(types.AlgorithmECDSA) {
			ecdsaBackends = info.Backends
		}
	}
	assert.Equal(t, []string{"software"}, ecdsaBackends, "the service's own backend declares ECDSA")
	require.NotNil(t, got.Allowed)
	for _, u := range got.Allowed.Uses {
		if u.Use == string(cryptoagility.UseCertificateIssuerSignature) {
			assert.Contains(t, u.Allowed, string(types.SigECDSAWithSHA256))
			assert.Equal(t, string(types.SigECDSAWithSHA256), u.Default)
			return
		}
	}
	t.Fatal("no certificate-issuer-signature use")
}

// TestAlgorithms_KeyStrengthIsBoundByTheDeclaredKeys: a keyless policy set
// rates an RSA or ECDSA name by the key sizes and curves the backends
// declare, not by the largest go-xkms supports: with only 2048-bit RSA
// keys no RSA signature meets a 128-bit minimum, and with only P-256 no
// ECDSA signature meets a 192-bit one.
func TestAlgorithms_KeyStrengthIsBoundByTheDeclaredKeys(t *testing.T) {
	signed := func(resp *types.AlgorithmsResponse, minStrength int) []string {
		resp.Signatures = []string{
			string(types.SigSHA256WithRSAPSS), string(types.SigSHA512WithRSAPSS),
			string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384), string(types.SigEd25519),
		}
		op := &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseKeyServiceSignature, MinStrength: minStrength}}}
		got, err := allowedAlgorithms(resp, "tenant-a", op, nil, nil, nil)
		require.NoError(t, err)
		for _, u := range got.Uses {
			if u.Use == string(cryptoagility.UseKeyServiceSignature) {
				return u.Allowed
			}
		}
		t.Fatal("no key-service-signature use")
		return nil
	}
	rsaOnly := func(sizes ...int) *types.AlgorithmsResponse {
		return &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
			{Algorithm: string(types.AlgorithmRSA), KeySizes: sizes, Backends: []string{"tpm2"}},
		}}
	}
	got := signed(rsaOnly(types.RSAKeySize2048), 128)
	assert.NotContains(t, got, string(types.SigSHA256WithRSAPSS), "a 2048-bit key is 112 bits")
	assert.NotContains(t, got, string(types.SigSHA512WithRSAPSS))
	// A name no declared key signs with keeps its keyless rating.
	assert.Contains(t, got, string(types.SigEd25519))

	got = signed(rsaOnly(types.RSAKeySize2048, types.RSAKeySize3072), 128)
	assert.Contains(t, got, string(types.SigSHA256WithRSAPSS), "a 3072-bit key reaches 128 bits")

	p256 := &types.AlgorithmsResponse{Signing: []types.AlgorithmInfo{
		{Algorithm: string(types.AlgorithmECDSA), Curves: []string{string(types.CurveP256)}, Backends: []string{"tpm2"}},
	}}
	got = signed(p256, 192)
	assert.NotContains(t, got, string(types.SigECDSAWithSHA384), "a P-256 key is 128 bits")
	got = signed(p256, 128)
	assert.Contains(t, got, string(types.SigECDSAWithSHA256))
	assert.Contains(t, got, string(types.SigECDSAWithSHA384))
}

// TestAlgorithms_PolicyReadFailureServesThePublicAnswer proves discovery
// does not fail for an authenticated caller whose policies cannot be read:
// it gets the public lists without an allowed set, as an anonymous caller
// does, and no store error text.
func TestAlgorithms_PolicyReadFailureServesThePublicAnswer(t *testing.T) {
	svc := newCryptoPolicyService(t)
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0,
		digestPolicy(types.HashSHA384, types.HashSHA512))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(tenantCtx("tenant-a"))
	cancel()
	_, _, readErr := svc.CryptoPolicies(ctx)
	require.Error(t, readErr, "the policy read must fail for this test to drive the fallback")

	got, err := svc.Algorithms(ctx)
	require.NoError(t, err, "discovery does not fail on a policy read error")
	require.NotNil(t, got)
	assert.Nil(t, got.Allowed, "no allowed set when it cannot be computed")
	assert.Equal(t, DiscoverAlgorithms().Hashes, got.Hashes, "the public lists are served")
}

// allowedAlgorithms is allowedAlgorithmsUnder for a response given by hand:
// the inventory is read from resp (inventoryOf).
func allowedAlgorithms(resp *types.AlgorithmsResponse, tenant string, operator, tenantPolicy *cryptoagility.Policy, issuer, logSigner *cryptoagility.Key) (*types.AllowedAlgorithms, error) {
	return allowedAlgorithmsUnder(resp, inventoryOf(resp), tenant, operator, tenantPolicy, issuer, logSigner)
}

// inventoryOf is the inventory of a response given by hand, whose backends
// agree keys on every curve and make every signature under every key; extra
// are keys resp does not carry.
func inventoryOf(resp *types.AlgorithmsResponse, extra ...*cryptoagility.Key) declaredInventory {
	curves := make(cryptoagility.Set)
	for _, info := range resp.Signing {
		for _, c := range info.Curves {
			curves[cryptoagility.Name(c)] = struct{}{}
		}
	}
	return declaredInventory{keys: append(declaredKeys(resp), extra...), agreementCurves: curves}
}

// declaredKeys returns the keys the backends of resp declare they hold:
// an RSA key per declared key size, a key per declared curve, and one key
// of any other algorithm. A declaration that cannot be rated (an ECDSA
// key with no curve, an algorithm the identifier table does not rate) is
// left out.
func declaredKeys(resp *types.AlgorithmsResponse) []*cryptoagility.Key {
	var keys []*cryptoagility.Key
	add := func(k *cryptoagility.Key) {
		if _, err := k.Strength(); err == nil {
			keys = append(keys, k)
		}
	}
	for _, infos := range [][]types.AlgorithmInfo{resp.Signing, resp.KeyEncapsulation} {
		for _, info := range infos {
			alg := cryptoagility.Name(info.Algorithm)
			switch {
			case len(info.KeySizes) > 0:
				for _, bits := range info.KeySizes {
					add(&cryptoagility.Key{Algorithm: alg, Bits: bits})
				}
			case len(info.Curves) > 0:
				for _, c := range info.Curves {
					add(&cryptoagility.Key{Algorithm: alg, Curve: cryptoagility.Name(c)})
				}
			default:
				add(&cryptoagility.Key{Algorithm: alg})
			}
		}
	}
	return keys
}

// testBackend is one declared backend of testInventory.
type testBackend struct {
	provider types.BackendType
	caps     types.Capabilities
}

// allowedNames returns the names each use allows, and the use's default, on
// a deployment of the backends under the operator policy.
func allowedNames(t *testing.T, operator *cryptoagility.Policy, backends map[string]testBackend) map[cryptoagility.Use]types.AllowedUse {
	t.Helper()
	require.NoError(t, operator.Validate())
	caps := make(map[string]types.Capabilities)
	var names []BackendType
	for name, b := range backends {
		caps[name] = b.caps
		names = append(names, BackendType(name))
	}
	resp, inventory := buildInventory(names, stubCapabilities(caps), func(name string) types.BackendType { return backends[name].provider })
	got, err := allowedAlgorithmsUnder(resp, inventory, "tenant-a", operator, nil, nil, nil)
	require.NoError(t, err)
	out := make(map[cryptoagility.Use]types.AllowedUse)
	for _, u := range got.Uses {
		out[cryptoagility.Use(u.Use)] = u
	}
	return out
}

func limitTo(up cryptoagility.UsePolicy) *cryptoagility.Policy {
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
}

// TestAlgorithms_ASignatureNeedsAKeyOfItsOwnBackend: under a minimum of 3072
// bits, the RSA-PSS of a TPM that holds RSA-2048 only is not offered because
// another backend holds an RSA-3072 key that never signs PSS.
func TestAlgorithms_ASignatureNeedsAKeyOfItsOwnBackend(t *testing.T) {
	rsaKeys := func(sizes ...int) types.Capabilities {
		return types.Capabilities{Keys: true, KeyAlgorithms: types.KeyAlgorithms{RSAKeySizes: sizes}}
	}
	backends := map[string]testBackend{
		"tpm":   {types.BackendTypeTPM2, rsaKeys(types.RSAKeySize2048)},
		"cloud": {types.BackendTypeGCPKMS, rsaKeys(types.RSAKeySize3072)},
	}
	const use = cryptoagility.UseKeyServiceSignature
	minimum := limitTo(cryptoagility.UsePolicy{Use: use, MinRSAModulus: types.RSAKeySize3072})
	assert.Equal(t, []string{string(types.SigSHA256WithRSA)}, allowedNames(t, minimum, backends)[use].Allowed)
	assert.Contains(t, allowedNames(t, nil, backends)[use].Allowed, string(types.SigSHA256WithRSAPSS), "no minimum, the TPM signs PSS")

	backends["tpm"] = testBackend{types.BackendTypeTPM2, rsaKeys(types.RSAKeySize2048, types.RSAKeySize3072)}
	assert.Contains(t, allowedNames(t, minimum, backends)[use].Allowed, string(types.SigSHA256WithRSAPSS), "the TPM holds the size too")
}

// TestAlgorithms_ExchangeNeedsKeyAgreement: a P-384 signing key is no key
// exchange, so without a backend that agrees ECDH keys neither P-384 nor its
// hybrid with ML-KEM-768 is published for IPsec.
func TestAlgorithms_ExchangeNeedsKeyAgreement(t *testing.T) {
	signer := types.Capabilities{Keys: true, KeyAlgorithms: types.KeyAlgorithms{ECDSACurves: []string{string(types.CurveP384)}}}
	kem := types.Capabilities{Keys: true, KeyEncapsulation: true,
		KeyAlgorithms: types.KeyAlgorithms{MLKEM: []types.QuantumAlgorithm{types.QuantumAlgorithmMLKEM768}}}
	backends := map[string]testBackend{"signer": {types.BackendTypeTPM2, signer}, "kem": {types.BackendTypeSoftware, kem}}
	u := allowedNames(t, nil, backends)[cryptoagility.UseIPsecKeyExchange]
	assert.Equal(t, []string{string(types.QuantumAlgorithmMLKEM768)}, u.Allowed)

	signer.KeyAgreement = true
	backends["signer"] = testBackend{types.BackendTypeSoftware, signer}
	u = allowedNames(t, nil, backends)[cryptoagility.UseIPsecKeyExchange]
	assert.Equal(t, []string{string(types.QuantumAlgorithmMLKEM768), string(types.CurveP384), "P-384+ML-KEM-768"}, u.Allowed)
	assert.Equal(t, "P-384+ML-KEM-768", u.Default)
}

// TestAlgorithms_PhoneOffersItsCreationTemplatesOnly: a phone creates RSA
// keys with PKCS#1 v1.5 padding and ECDSA keys under the hash of their
// curve, so discovery offers no other signature for its keys.
func TestAlgorithms_PhoneOffersItsCreationTemplatesOnly(t *testing.T) {
	phone := map[string]testBackend{"handset": {types.BackendTypePhone, types.Capabilities{Keys: true, KeyAlgorithms: types.KeyAlgorithms{
		RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072}, ECDSACurves: []string{string(types.CurveP384)}}}}}
	assert.ElementsMatch(t, []string{string(types.SigSHA256WithRSA), string(types.SigSHA384WithRSA), string(types.SigSHA512WithRSA),
		string(types.SigECDSAWithSHA384)}, allowedNames(t, nil, phone)[cryptoagility.UseKeyServiceSignature].Allowed)
}

// TestAlgorithms_DevicePolicyNamesTheSignerThatExists: a device-share policy
// is signed and verified with Ed25519 only, so a policy that allows the use
// only another signature leaves it no name and no default.
func TestAlgorithms_DevicePolicyNamesTheSignerThatExists(t *testing.T) {
	backends := map[string]testBackend{"software": {types.BackendTypeSoftware, types.Capabilities{Keys: true,
		KeyAlgorithms: types.KeyAlgorithms{ECDSACurves: []string{string(types.CurveP256)}, Ed25519: true}}}}
	const use = cryptoagility.UseDevicePolicyStatement
	u := allowedNames(t, limitTo(cryptoagility.UsePolicy{Use: use,
		Allowed: []cryptoagility.Name{cryptoagility.Name(types.SigECDSAWithSHA256)}}), backends)[use]
	assert.Empty(t, u.Allowed)
	assert.Empty(t, u.Default)

	u = allowedNames(t, nil, backends)[use]
	assert.Equal(t, []string{string(types.SigEd25519)}, u.Allowed)
	assert.Equal(t, string(types.SigEd25519), u.Default)
}
