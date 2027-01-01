//go:build codec_json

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

package handlers

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-qrdb/sdk/go/clusterenroll"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/linter"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// enrollingEKCertificate returns a self-signed endorsement key certificate
// from which the CA can derive the two otherNames of TCG DevID v1 r12 section
// 8.1: it names the TPM manufacturer and carries an authority key identifier.
func enrollingEKCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x0102030405),
		Subject: pkix.Name{
			CommonName: "ek-enrolling-member",
			ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: ca.OIDTCGAttributeTPMManufacturer, Value: "id:53544D20"},
			},
		},
		AuthorityKeyId: []byte{0xA1, 0xB2, 0xC3, 0xD4, 0xE5},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// devIDPublicArea encodes pub as the public area of a TPM-resident IDevID
// (or, for DevIDKeyAttestation, IAK) with the TCG key policy the CA checks.
func devIDPublicArea(t *testing.T, pub *ecdsa.PublicKey, kind tpm2.DevIDKeyKind) []byte {
	t.Helper()
	policy, err := tpm2.DevIDKeyPolicyDigest(kind, gotpm.TPMAlgSHA256)
	require.NoError(t, err)
	point, err := pub.Bytes()
	require.NoError(t, err)
	coordLen := (len(point) - 1) / 2
	return gotpm.Marshal(gotpm.TPMTPublic{
		Type:       gotpm.TPMAlgECC,
		NameAlg:    gotpm.TPMAlgSHA256,
		AuthPolicy: gotpm.TPM2BDigest{Buffer: policy},
		ObjectAttributes: gotpm.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			AdminWithPolicy:     true,
			SignEncrypt:         true,
			Restricted:          kind == tpm2.DevIDKeyAttestation,
		},
		Parameters: gotpm.NewTPMUPublicParms(gotpm.TPMAlgECC, &gotpm.TPMSECCParms{
			CurveID: gotpm.TPMECCNistP256,
			Scheme: gotpm.TPMTECCScheme{
				Scheme: gotpm.TPMAlgECDSA,
				Details: gotpm.NewTPMUAsymScheme(gotpm.TPMAlgECDSA,
					&gotpm.TPMSSigSchemeECDSA{HashAlg: gotpm.TPMAlgSHA256}),
			},
		}),
		Unique: gotpm.NewTPMUPublicID(gotpm.TPMAlgECC, &gotpm.TPMSECCPoint{
			X: gotpm.TPM2BECCParameter{Buffer: point[1 : 1+coordLen]},
			Y: gotpm.TPM2BECCParameter{Buffer: point[1+coordLen:]},
		}),
	})
}

// certifyWithIAK returns the TPM2_Certify statement over subjectPub and its
// signature by iakKey in the raw r||s form a TCG-CSR-IDEVID carries.
func certifyWithIAK(t *testing.T, iakKey *ecdsa.PrivateKey, subjectPub []byte) (info, signature []byte) {
	t.Helper()
	subject, err := gotpm.Unmarshal[gotpm.TPMTPublic](subjectPub)
	require.NoError(t, err)
	name, err := gotpm.ObjectName(subject)
	require.NoError(t, err)
	info = gotpm.Marshal(gotpm.TPMSAttest{
		Magic: gotpm.TPMGeneratedValue,
		Type:  gotpm.TPMSTAttestCertify,
		Attested: gotpm.NewTPMUAttest(gotpm.TPMSTAttestCertify,
			&gotpm.TPMSCertifyInfo{Name: *name, QualifiedName: *name}),
	})
	digest := sha256.Sum256(info)
	r, s, err := ecdsa.Sign(rand.Reader, iakKey, digest[:])
	require.NoError(t, err)
	signature = make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return info, signature
}

// signedTCGCSR returns the wire form of a TCG-CSR-IDEVID the CA verifies and
// signs: the keys are software keys, but every proof in it is genuine.
func signedTCGCSR(t *testing.T, ekCert *x509.Certificate) []byte {
	t.Helper()
	iakKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	idevidKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signingPub := devIDPublicArea(t, &idevidKey.PublicKey, tpm2.DevIDKeySigning)
	certifyInfo, certifySig := certifyWithIAK(t, iakKey, signingPub)
	size := func(n int) [4]byte {
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], uint32(n))
		return out
	}
	content := tpm2.TCG_IDEVID_CONTENT{
		StructVer:         size(0x00000100),
		HashAlgoId:        size(int(gotpm.TPMAlgSHA256)),
		HashSz:            size(sha256.Size),
		ProdModel:         []byte("xkms-node"),
		ProdSerial:        []byte("SN-3826"),
		EkCert:            ekCert.Raw,
		AttestPub:         devIDPublicArea(t, &iakKey.PublicKey, tpm2.DevIDKeyAttestation),
		SigningPub:        signingPub,
		SgnCertifyInfo:    certifyInfo,
		SgnCertifyInfoSig: certifySig,
	}
	content.ProdModelSz = size(len(content.ProdModel))
	content.ProdSerialSz = size(len(content.ProdSerial))
	content.EkCertSZ = size(len(content.EkCert))
	content.AttestPubSZ = size(len(content.AttestPub))
	content.SigningPubSZ = size(len(content.SigningPub))
	content.SgnCertifyInfoSZ = size(len(content.SgnCertifyInfo))
	content.SgnCertifyInfoSignatureSZ = size(len(content.SgnCertifyInfoSig))

	packedContent, err := tpm2.PackIDevIDContent(&content)
	require.NoError(t, err)
	digest := sha256.Sum256(packedContent)
	signature, err := ecdsa.SignASN1(rand.Reader, idevidKey, digest[:])
	require.NoError(t, err)

	packed, err := tpm2.PackIDevIDCSR(&tpm2.TCG_CSR_IDEVID{
		StructVer:   size(0x00000100),
		Contents:    size(len(packedContent)),
		SigSz:       size(len(signature)),
		CsrContents: content,
		Signature:   signature,
	})
	require.NoError(t, err)
	return packed
}

// clusterEnrollment is a TCG-CSR-IDEVID order finalized through pre-sign
// hooks and a real pkg/ca CA.
type clusterEnrollment struct {
	addresses   []string                        // the order's permanent-identifiers
	validated   []string                        // the challenges that validated it
	hooks       []OrderPreSignHook              // run before signing
	configureCA func(*ca.MultiIdentityCAConfig) // changes the CA's configuration, when set
	clusterCACN string                          // the identity that signs, when set
	wrapCA      func(ca.TCGCA) ca.TCGCA         // stands in front of the CA, when set
}

// finalize returns the delivered PEM chain and the endorsement key
// certificate the CSR carried.
func (e clusterEnrollment) finalize(t *testing.T) (chain []byte, ekCert *x509.Certificate, err error) {
	t.Helper()
	attempt, ekCert := e.ready(t)
	chain, err = attempt()
	return chain, ekCert, err
}

// ready returns the finalize request of a ready order, which a client may
// repeat, and the endorsement key certificate its CSR carries.
func (e clusterEnrollment) ready(t *testing.T) (attempt func() ([]byte, error), ekCert *x509.Certificate) {
	t.Helper()
	ekCert = enrollingEKCertificate(t)
	anchors := filepath.Join(t.TempDir(), "ek-roots.pem")
	require.NoError(t, os.WriteFile(anchors, encodeCertificatePEM(ekCert.Raw), 0o600))

	service, _, cleanup := setupTestService(t)
	t.Cleanup(cleanup)
	issuanceCA := newIssuanceCA(t, func(config *ca.MultiIdentityCAConfig) {
		config.TCGConfig = &ca.TCGConfig{
			TrustAnchors: &truststore.Config{ExternalRootPaths: []string{anchors}},
		}
		if e.configureCA != nil {
			e.configureCA(config)
		}
	})
	if e.wrapCA != nil {
		issuanceCA = e.wrapCA(issuanceCA)
	}
	setCA(t, service, issuanceCA)
	service.clusterCACN = e.clusterCACN
	registry := NewOrderPreSignHookRegistry()
	for _, hook := range e.hooks {
		registry.Register(hook)
	}
	service.SetOrderPreSignHooks(registry)

	account := createTestAccount(t, service, generateTestKey(t))
	order := &entities.ACMEOrder{ID: 3826, AccountID: account.ID, Status: common.StatusReady}
	for _, address := range e.addresses {
		order.Identifiers = append(order.Identifiers,
			entities.ACMEIdentifier{Type: common.AuthzTypePermanentIdentifier, Value: address})
	}
	csr := signedTCGCSR(t, ekCert)
	return func() ([]byte, error) {
		req := httptest.NewRequest("POST", service.baseRESTURI+"/acme/order/3826/finalize", nil)
		_, _, chain, _, err := service.finalizeTCGCSR("198.51.100.20:4444", csr, req, account, order, e.validated)
		return chain, err
	}, ekCert
}

// enrollThroughHookAndCA finalizes a TCG-CSR-IDEVID order for address through
// hooks and a real pkg/ca CA, and returns the two issued certificates with
// the otherNames the endorsement key certificate obliges both to carry.
func enrollThroughHookAndCA(
	t *testing.T, address string, validated []string, hooks ...OrderPreSignHook,
) (iak, idevid *x509.Certificate, otherNames []ca.OtherName, err error) {
	t.Helper()
	return clusterEnrollment{addresses: []string{address}, validated: validated, hooks: hooks}.certificates(t)
}

// certificates finalizes e and returns the two issued certificates with the
// otherNames both must carry.
func (e clusterEnrollment) certificates(t *testing.T) (iak, idevid *x509.Certificate, otherNames []ca.OtherName, err error) {
	t.Helper()
	chain, ekCert, err := e.finalize(t)
	if err != nil {
		return nil, nil, nil, err
	}

	// The IAK certificate leads the delivered chain, the IDevID follows.
	certs := parsePEMChain(t, chain)
	require.GreaterOrEqual(t, len(certs), 2)
	identity, err := ca.TCGDeviceIdentityFromEKCertificate(ekCert, "")
	require.NoError(t, err)
	otherNames, err = identity.OtherNames()
	require.NoError(t, err)
	require.Len(t, otherNames, 2)
	return certs[0], certs[1], otherNames, nil
}

// assertOneSANWithOtherNames asserts that cert carries one non-critical
// subjectAltName extension, and in it the given otherNames.
func assertOneSANWithOtherNames(t *testing.T, cert *x509.Certificate, want []ca.OtherName) {
	t.Helper()
	sans := subjectAltNames(cert)
	require.Len(t, sans, 1, "a certificate carries one subjectAltName extension")
	assert.False(t, sans[0].Critical)
	got, err := ca.ParseOtherNames(sans)
	require.NoError(t, err)
	require.Len(t, got, len(want))
	for i := range want {
		assert.True(t, want[i].TypeID.Equal(got[i].TypeID), "otherName %d has type %s", i, got[i].TypeID)
	}
}

// TestClusterMemberEnrollment_NodeURIInTheOneSAN issues a member's
// certificates through the node URI hook and a real CA together: the IDevID
// names the node beside the two TCG otherNames, the IAK does not name it.
func TestClusterMemberEnrollment_NodeURIInTheOneSAN(t *testing.T) {
	members := map[uint64]string{1: "10.0.0.1:8300", 2: "node-2.example.com:8300", 3: "[2001:db8::3]:8300"}
	// A joining node compares the name with clusterenroll.NodeURI, which
	// percent-encodes the brackets of an IPv6 address.
	nodeURIs := map[string]string{
		"10.0.0.1:8300":           "spiffe://xkms.cluster/node/10.0.0.1:8300",
		"node-2.example.com:8300": "spiffe://xkms.cluster/node/node-2.example.com:8300",
		"[2001:db8::3]:8300":      "spiffe://xkms.cluster/node/%5B2001:db8::3%5D:8300",
	}
	for _, address := range members {
		t.Run(address, func(t *testing.T) {
			iak, idevid, otherNames, err := enrollThroughHookAndCA(t, address,
				[]string{common.ChallengeTypeEnroll01}, NewClusterNodeURISANHook(testTrustDomain, members))
			require.NoError(t, err)

			assertOneSANWithOtherNames(t, idevid, otherNames)
			require.Len(t, idevid.URIs, 1)
			assert.Equal(t, nodeURIs[address], idevid.URIs[0].String())
			assert.Equal(t, clusterenroll.NodeURI(testTrustDomain, address), idevid.URIs[0].String())

			assertOneSANWithOtherNames(t, iak, otherNames)
			assert.Empty(t, iak.URIs, "the IAK certificate does not name the node")
		})
	}
}

// TestClusterMemberEnrollment_NoNodeURIWithoutProof issues through the same
// hook and CA for orders that are not a proven member's.
func TestClusterMemberEnrollment_NoNodeURIWithoutProof(t *testing.T) {
	tests := []struct {
		name      string
		address   string
		validated []string
	}{
		{"not a member", "10.0.0.9:8300", []string{common.ChallengeTypeEnroll01}},
		{"member address not proven by enroll-01", "10.0.0.1:8300", []string{common.ChallengeTypeDeviceAttest01}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iak, idevid, otherNames, err := enrollThroughHookAndCA(t, tt.address, tt.validated,
				NewClusterNodeURISANHook(testTrustDomain, testMembers))
			require.NoError(t, err)

			assertOneSANWithOtherNames(t, idevid, otherNames)
			assert.Empty(t, idevid.URIs)
			assertOneSANWithOtherNames(t, iak, otherNames)
			assert.Empty(t, iak.URIs)
		})
	}
}

// TestClusterMemberEnrollment_NoNodeURIForTwoDevices finalizes an order with
// two devices, one of them a member: the CSR may be the other device's, so the
// certificate names no node, whichever identifier comes first.
func TestClusterMemberEnrollment_NoNodeURIForTwoDevices(t *testing.T) {
	for name, addresses := range map[string][]string{
		"member first": {"10.0.0.1:8300", "10.0.0.9:8300"},
		"member last":  {"10.0.0.9:8300", "10.0.0.1:8300"},
		"two members":  {"10.0.0.2:8300", "10.0.0.1:8300"},
	} {
		t.Run(name, func(t *testing.T) {
			iak, idevid, otherNames, err := clusterEnrollment{
				addresses: addresses,
				validated: []string{common.ChallengeTypeEnroll01},
				hooks:     []OrderPreSignHook{NewClusterNodeURISANHook(testTrustDomain, testMembers)},
			}.certificates(t)
			require.NoError(t, err)

			assertOneSANWithOtherNames(t, idevid, otherNames)
			assert.Empty(t, idevid.URIs)
			assert.Empty(t, iak.URIs)
		})
	}
}

// clusterIssuerCN is the dedicated cluster intermediate of the chain tests.
const clusterIssuerCN = "Finalize Issuance Cluster CA"

// intermediateCA returns the configuration of an intermediate under parent.
func intermediateCA(cn, parent string, leafOnly bool) ca.Identity {
	keys := ca.DefaultKeyConfig()
	keys[0].KeyType = "CA"
	identity := ca.Identity{
		Subject:  ca.Subject{CommonName: cn, Organization: "Organization", Country: "US"},
		Valid:    ca.DefaultIntermediateValidityYears,
		Keys:     keys,
		ParentCA: parent,
	}
	if leafOnly {
		identity.MaxPathLengthZero = true
	} else {
		identity.MaxPathLength = 1
	}
	return identity
}

// TestClusterMemberEnrollment_DeliversTheSigningIssuersChain issues a member's
// certificates from the configured cluster issuer and builds the path with
// nothing but the delivered chain and the root.
func TestClusterMemberEnrollment_DeliversTheSigningIssuersChain(t *testing.T) {
	const (
		rootCN    = "Finalize Issuance Test CA"
		defaultCN = "Finalize Issuance Default CA"
		groupCN   = "Finalize Issuance Group CA"
	)
	tests := []struct {
		name          string
		intermediates []ca.Identity
		clusterCACN   string
		wantChain     []string // the subjects after the two device certificates
	}{
		{
			name:          "sibling of the default issuer",
			intermediates: []ca.Identity{intermediateCA(defaultCN, rootCN, true), intermediateCA(clusterIssuerCN, rootCN, true)},
			clusterCACN:   clusterIssuerCN,
			wantChain:     []string{clusterIssuerCN, rootCN},
		},
		{
			name: "under an intermediate the CA bundle does not list",
			intermediates: []ca.Identity{
				intermediateCA(defaultCN, rootCN, true),
				intermediateCA(groupCN, rootCN, false),
				intermediateCA(clusterIssuerCN, groupCN, true),
			},
			clusterCACN: clusterIssuerCN,
			wantChain:   []string{clusterIssuerCN, groupCN, rootCN},
		},
		{
			name:          "the default issuer itself",
			intermediates: []ca.Identity{intermediateCA(defaultCN, rootCN, true)},
			clusterCACN:   defaultCN,
			wantChain:     []string{defaultCN, rootCN},
		},
		{
			name:          "no cluster issuer configured",
			intermediates: []ca.Identity{intermediateCA(defaultCN, rootCN, true), intermediateCA(clusterIssuerCN, rootCN, true)},
			wantChain:     []string{defaultCN, rootCN},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain, _, err := clusterEnrollment{
				addresses: []string{"10.0.0.1:8300"},
				validated: []string{common.ChallengeTypeEnroll01},
				hooks:     []OrderPreSignHook{NewClusterNodeURISANHook(testTrustDomain, testMembers)},
				configureCA: func(config *ca.MultiIdentityCAConfig) {
					config.Identity[0].MaxPathLength = 2
					config.Identity = append(config.Identity, tt.intermediates...)
					// The TPM endorsement intermediate of the default
					// hierarchy, which pkg/ca keeps whole.
					endorsement := intermediateCA("Finalize Issuance Endorsement CA", rootCN, true)
					endorsement.Purpose = ca.IdentityPurposeTPMEndorsement
					config.Identity = append(config.Identity, endorsement)
					config.SelectedCA = 1
				},
				clusterCACN: tt.clusterCACN,
			}.finalize(t)
			require.NoError(t, err)

			certs := parsePEMChain(t, chain)
			require.Greater(t, len(certs), 2)
			var subjects []string
			for _, issuer := range certs[2:] {
				subjects = append(subjects, issuer.Subject.CommonName)
			}
			assert.Equal(t, tt.wantChain, subjects)

			roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(certs[len(certs)-1])
			for _, issuer := range certs[2 : len(certs)-1] {
				intermediates.AddCert(issuer)
			}
			for _, leaf := range certs[:2] {
				_, err = leaf.Verify(x509.VerifyOptions{
					Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
				})
				assert.NoError(t, err, "%s has no path to the root", leaf.Subject.CommonName)
			}
		})
	}
}

// unreadableOnceCA is a CA whose certificate store fails the first read of the
// certificate named cn. It counts the TCG-CSRs it is asked to sign.
type unreadableOnceCA struct {
	ca.TCGCA
	cn     string
	failed bool
	signed int
}

func (c *unreadableOnceCA) Certificate(ctx context.Context, attrs *types.KeyAttributes) (*x509.Certificate, error) {
	if attrs.CN == c.cn && !c.failed {
		c.failed = true
		return nil, ca.ErrCertificateNotFound
	}
	return c.TCGCA.Certificate(ctx, attrs)
}

func (c *unreadableOnceCA) IssuerForIdentity(ctx context.Context, cn string) (crypto.Signer, *x509.Certificate, error) {
	return c.TCGCA.(ca.IdentityIssuer).IssuerForIdentity(ctx, cn)
}

func (c *unreadableOnceCA) SignTCGCSRIDevID(ctx context.Context, csr *tpm2.TCG_CSR_IDEVID, request *ca.CertificateRequest) (iakDER, idevidDER []byte, err error) {
	c.signed++
	return c.TCGCA.SignTCGCSRIDevID(ctx, csr, request)
}

// TestClusterMemberEnrollment_UnreadableParentSignsNothing finalizes an order
// while the parent of the cluster issuer cannot be read: nothing is signed. An
// attempt after the store recovered delivers the whole chain.
func TestClusterMemberEnrollment_UnreadableParentSignsNothing(t *testing.T) {
	const (
		rootCN  = "Finalize Issuance Test CA"
		groupCN = "Finalize Issuance Group CA"
	)
	store := &unreadableOnceCA{cn: groupCN}
	attempt, _ := clusterEnrollment{
		addresses: []string{"10.0.0.1:8300"},
		validated: []string{common.ChallengeTypeEnroll01},
		hooks:     []OrderPreSignHook{NewClusterNodeURISANHook(testTrustDomain, testMembers)},
		configureCA: func(config *ca.MultiIdentityCAConfig) {
			config.Identity[0].MaxPathLength = 2
			endorsement := intermediateCA("Finalize Issuance Endorsement CA", rootCN, true)
			endorsement.Purpose = ca.IdentityPurposeTPMEndorsement
			config.Identity = append(config.Identity,
				intermediateCA("Finalize Issuance Default CA", rootCN, true),
				intermediateCA(groupCN, rootCN, false),
				intermediateCA(clusterIssuerCN, groupCN, true),
				endorsement)
			config.SelectedCA = 1
		},
		clusterCACN: clusterIssuerCN,
		wrapCA: func(inner ca.TCGCA) ca.TCGCA {
			store.TCGCA = inner
			return store
		},
	}.ready(t)

	chain, err := attempt()
	var problem *entities.Error
	if assert.ErrorAs(t, err, &problem) {
		assert.Equal(t, http.StatusInternalServerError, problem.Status)
	}
	assert.Empty(t, chain)
	assert.True(t, store.failed, "the parent was read")
	assert.Zero(t, store.signed, "nothing is signed without the issuer's path")

	chain, err = attempt()
	require.NoError(t, err)
	var subjects []string
	for _, issuer := range parsePEMChain(t, chain)[2:] {
		subjects = append(subjects, issuer.Subject.CommonName)
	}
	assert.Equal(t, []string{clusterIssuerCN, groupCN, rootCN}, subjects)
	assert.Equal(t, 1, store.signed)
}

// TestClusterMemberEnrollment_RefusesPreEncodedSAN pins the CA's refusal of a
// hook that returns a finished subjectAltName extension: beside the two
// otherNames it would be a second one.
func TestClusterMemberEnrollment_RefusesPreEncodedSAN(t *testing.T) {
	uri, err := parseURISAN("spiffe://xkms.cluster/node/10.0.0.1:8300")
	require.NoError(t, err)
	san, err := ca.BuildSubjectAltName(pkix.Name{CommonName: "xkms-node"}, nil, nil, nil, []*url.URL{uri}, nil, nil)
	require.NoError(t, err)

	_, _, _, err = enrollThroughHookAndCA(t, "10.0.0.1:8300", []string{common.ChallengeTypeEnroll01},
		func(*OrderPreSignHookContext) ([]pkix.Extension, error) { return []pkix.Extension{san}, nil })
	require.Error(t, err)
}

// finalizeOrdinaryOrder finalizes a dns order whose lint admits URI names
// through hook, and returns the response and the certificate, if one is issued.
func finalizeOrdinaryOrder(t *testing.T, hook OrderPreSignHook) (*httptest.ResponseRecorder, *x509.Certificate) {
	t.Helper()
	hooks := NewOrderPreSignHookRegistry()
	hooks.Register(hook)
	var issued *x509.Certificate
	finalized := NewOrderFinalizeHookRegistry()
	finalized.Register(func(ctx *OrderFinalizeHookContext) error {
		issued = ctx.Certificate
		return nil
	})
	resp := finalizeIdentifierThroughCA(t, elliptic.P256(), &Params{
		Lint:               linter.PrivatePKIConfig().Admit(linter.Identifiers{SVID: true}),
		OrderPreSignHooks:  hooks,
		OrderFinalizeHooks: finalized,
	}, entities.ACMEIdentifier{Type: common.AuthzTypeDNS, Value: "example.com"})
	return resp, issued
}

// assertRefusedBeforeSigning finalizes a member's TCG-CSR-IDEVID order and an
// ordinary order through hook, and asserts that both stop at the hook's result.
func assertRefusedBeforeSigning(t *testing.T, hook OrderPreSignHook, reason string) {
	t.Helper()
	_, _, _, err := enrollThroughHookAndCA(t, "10.0.0.1:8300", []string{common.ChallengeTypeEnroll01}, hook)
	var problem *entities.Error
	if assert.ErrorAs(t, err, &problem, "TCG-CSR-IDEVID order") {
		assert.Contains(t, problem.Detail, "Pre-sign hook failed")
		assert.Contains(t, problem.Detail, reason)
	}

	resp, issued := finalizeOrdinaryOrder(t, hook)
	assert.Equal(t, http.StatusInternalServerError, resp.Code, "ordinary order")
	assert.Contains(t, resp.Body.String(), "Pre-sign hook failed")
	assert.Contains(t, resp.Body.String(), reason)
	assert.Nil(t, issued)
}

// TestFinalize_RefusesAnUnusableHookURI verifies on both signing paths that a
// URI no certificate can carry stops the order, even beside a usable one: the
// CA would leave it out of the certificate without a word.
func TestFinalize_RefusesAnUnusableHookURI(t *testing.T) {
	usable := &url.URL{Scheme: "spiffe", Host: "xkms.cluster", Path: "/svc/example"}
	for name, tt := range map[string]struct {
		uri    *url.URL
		reason string
	}{
		"nil":                 {nil, "nil"},
		"empty":               {&url.URL{}, "absolute"},
		"no scheme":           {&url.URL{Host: "xkms.cluster", Path: "/svc/example"}, "absolute"},
		"query is not IA5":    {&url.URL{Scheme: "spiffe", Host: "xkms.cluster", RawQuery: "name=\u00fc"}, "IA5"},
		"opaque is not IA5":   {&url.URL{Scheme: "urn", Opaque: "node:\u00fc"}, "IA5"},
		"scheme is not a URI": {&url.URL{Scheme: "1x", Opaque: "node"}, "parse"},
	} {
		t.Run(name, func(t *testing.T) {
			assertRefusedBeforeSigning(t, func(ctx *OrderPreSignHookContext) ([]pkix.Extension, error) {
				ctx.URIs = append(ctx.URIs, usable, tt.uri)
				return nil, nil
			}, tt.reason)
		})
	}
}

// TestFinalize_RefusesAHookSANBesideAHookURI verifies on both signing paths
// that a subjectAltName extension from one hook stops the order when another
// grants a URI, whichever runs first: the extension would take the place of the
// names, and the URI with them.
func TestFinalize_RefusesAHookSANBesideAHookURI(t *testing.T) {
	san, err := ca.BuildSubjectAltName(
		pkix.Name{CommonName: "example.com"}, []string{"example.com"}, nil, nil, nil, nil, nil)
	require.NoError(t, err)
	require.True(t, san.Id.Equal(subjectAltNameOID))
	grantURI := func(ctx *OrderPreSignHookContext) ([]pkix.Extension, error) {
		ctx.URIs = append(ctx.URIs, &url.URL{Scheme: "spiffe", Host: "xkms.cluster", Path: "/svc/example"})
		return nil, nil
	}
	encodeSAN := func(*OrderPreSignHookContext) ([]pkix.Extension, error) {
		return []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{5, 0}}, san}, nil
	}
	for name, order := range map[string][]OrderPreSignHook{
		"extension first": {encodeSAN, grantURI},
		"URI first":       {grantURI, encodeSAN},
	} {
		t.Run(name, func(t *testing.T) {
			hooks := NewOrderPreSignHookRegistry()
			for _, hook := range order {
				hooks.Register(hook)
			}
			assertRefusedBeforeSigning(t, hooks.Execute, "subjectAltName extension")
		})
	}
}

// TestFinalize_HookURIOnAnOrdinaryOrder issues an ordinary order through a
// hook that grants a URI: the certificate has it beside the CSR's own name in
// one subjectAltName extension.
func TestFinalize_HookURIOnAnOrdinaryOrder(t *testing.T) {
	granted, err := parseURISAN("spiffe://xkms.cluster/svc/example")
	require.NoError(t, err)
	hooks := NewOrderPreSignHookRegistry()
	hooks.Register(func(ctx *OrderPreSignHookContext) ([]pkix.Extension, error) {
		ctx.URIs = append(ctx.URIs, granted)
		return nil, nil
	})
	var issued *x509.Certificate
	finalized := NewOrderFinalizeHookRegistry()
	finalized.Register(func(ctx *OrderFinalizeHookContext) error {
		issued = ctx.Certificate
		return nil
	})

	id := entities.ACMEIdentifier{Type: common.AuthzTypeDNS, Value: "example.com"}

	// The private-PKI lint refuses a URI name outside an x509-svid order, so
	// the hook's name reaches the CA but not a certificate.
	resp := finalizeIdentifierThroughCA(t, elliptic.P256(), &Params{
		Lint:               linter.PrivatePKIConfig(),
		OrderPreSignHooks:  hooks,
		OrderFinalizeHooks: finalized,
	}, id)
	require.NotEqual(t, http.StatusOK, resp.Code)
	require.Nil(t, issued)

	resp = finalizeIdentifierThroughCA(t, elliptic.P256(), &Params{
		Lint:               linter.PrivatePKIConfig().Admit(linter.Identifiers{SVID: true}),
		OrderPreSignHooks:  hooks,
		OrderFinalizeHooks: finalized,
	}, id)

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	require.NotNil(t, issued)
	require.Len(t, subjectAltNames(issued), 1)
	assert.Equal(t, []string{"example.com"}, issued.DNSNames)
	require.Len(t, issued.URIs, 1)
	assert.Equal(t, granted.String(), issued.URIs[0].String())
}
