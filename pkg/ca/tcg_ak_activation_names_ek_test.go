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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// The AK certificate an activation issues names the EK the CA verified and
// sealed the challenge to (finding 5 of #3481): a permanentIdentifier of the
// EK certificate's SHA-256 under tcg-on-ekPermIdSha256. An appraisal of a
// quote by that AK therefore ties it to the EK and reads the EK's root
// class; without the name the AK had no class at all.
func TestCompleteAKActivation_AKNamesTheVerifiedEK(t *testing.T) {
	f := newAKActivationFixture(t)
	ekRoot, ekDER := issueSoftwareEKUnderRoot(t, "SN-AK-EK")
	device := buildSoftwareTCGCSRWithEKCert(t, softwareCSRModel, "SN-AK-EK", ekDER)
	trustEKRoot(t, f.ca, ekRoot)
	f.akPub = device.iakKey.Public()
	f.akArea = device.csr.CsrContents.AttestPub
	f.ekCertDER = device.csr.CsrContents.EkCert
	f.request.Subject.CommonName = "ak-SN-AK-EK"

	challenge := f.begin(t)
	akCert, err := f.ca.CompleteAKActivation(context.Background(), challenge.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)

	digest := sha256.Sum256(f.ekCertDER)
	id, assigner := akPermanentIdentifier(t, akCert)
	assert.Equal(t, hex.EncodeToString(digest[:]), id)
	assert.True(t, assigner.Equal(OIDTCGOnEKPermIdSha256), "assigner = %v", assigner)

	// The served appraisal of a quote by that AK, with the tenant
	// endorsing the AK's issuer and the EK's root.
	ctx := context.Background()
	const tenant = "acme"
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	appraiser, err := appraisal.NewAppraiser(store)
	require.NoError(t, err)
	certPEM := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	ekCert, err := x509.ParseCertificate(f.ekCertDER)
	require.NoError(t, err)
	for _, e := range []appraisal.PutEndorsementRequest{
		{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: certPEM(f.request.IssuerCert)},
		{Name: "tpm-manufacturer", Kind: appraisal.EndorsementEKRoot, CertificatePEM: certPEM(ekRoot)},
	} {
		_, err := appraiser.PutEndorsement(ctx, tenant, &e)
		require.NoError(t, err, e.Name)
	}
	pcrs := appraisaltest.PCRValues(0, 7)
	ak := &appraisaltest.AttestationKey{Certificate: akCert, Key: device.iakKey}
	quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
	require.NoError(t, err)
	result, err := appraiser.AppraiseQuote(ctx, tenant, &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: certPEM(akCert),
		EKCertificatePEM: certPEM(ekCert),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            []byte("n"),
		PCRs:             pcrs,
	})
	require.NoError(t, err)
	assert.Equal(t, claims.RootHardwareRooted, result.RootClass, "checks: %+v", result.Checks)
}


// A caller that reuses its EK certificate buffer after BeginAKActivation
// returns cannot change the EK the issued AK certificate names: the
// permanent identifier is that of the EK Begin verified (#3523).
func TestCompleteAKActivation_AKNamesTheEKBeginVerified(t *testing.T) {
	f := newAKActivationFixture(t)
	ekRoot, ekDER := issueSoftwareEKUnderRoot(t, "SN-AK-REUSE")
	device := buildSoftwareTCGCSRWithEKCert(t, softwareCSRModel, "SN-AK-REUSE", ekDER)
	trustEKRoot(t, f.ca, ekRoot)
	f.akPub = device.iakKey.Public()
	f.akArea = device.csr.CsrContents.AttestPub
	f.ekCertDER = device.csr.CsrContents.EkCert
	f.request.Subject.CommonName = "ak-SN-AK-REUSE"
	verified := sha256.Sum256(f.ekCertDER)

	challenge := f.begin(t)
	// The caller reuses the buffer it passed to Begin.
	for i := range f.ekCertDER {
		f.ekCertDER[i] ^= 0xff
	}
	akCert, err := f.ca.CompleteAKActivation(context.Background(), challenge.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)

	id, _ := akPermanentIdentifier(t, akCert)
	assert.Equal(t, hex.EncodeToString(verified[:]), id)
}

// issueSoftwareEKUnderRoot returns a test TPM manufacturer root and the DER
// of an EK certificate for serial it issues, so the root, not the EK, is
// the endorsed ek-root.
func issueSoftwareEKUnderRoot(t *testing.T, serial string) (*x509.Certificate, []byte) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test TPM manufacturer root"},
		SubjectKeyId:          softwareCSREKAuthorityKeyID,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	ekKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ekTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(0x0102030405),
		Subject: pkix.Name{
			CommonName: "ek-" + serial,
			ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: OIDTCGAttributeTPMManufacturer, Value: softwareCSRManufacturer},
			},
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	ekDER, err := x509.CreateCertificate(rand.Reader, ekTemplate, root, &ekKey.PublicKey, rootKey)
	require.NoError(t, err)
	return root, ekDER
}

// trustEKRoot makes root the CA's one EK trust anchor.
func trustEKRoot(t *testing.T, ca *CA, root *x509.Certificate) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ek-roots.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600))
	ca.config = &MultiIdentityCAConfig{TCGConfig: &TCGConfig{
		TrustAnchors: &truststore.Config{ExternalRootPaths: []string{path}},
	}}
}

// akPermanentIdentifier reads the one permanentIdentifier otherName of
// cert's subjectAltName.
func akPermanentIdentifier(t *testing.T, cert *x509.Certificate) (string, asn1.ObjectIdentifier) {
	t.Helper()
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names asn1.RawValue
		_, err := asn1.Unmarshal(ext.Value, &names)
		require.NoError(t, err)
		for in := names.Bytes; len(in) > 0; {
			var name asn1.RawValue
			rest, err := asn1.Unmarshal(in, &name)
			require.NoError(t, err)
			in = rest
			if name.Class != asn1.ClassContextSpecific || name.Tag != 0 {
				continue
			}
			var typeID asn1.ObjectIdentifier
			value, err := asn1.Unmarshal(name.Bytes, &typeID)
			require.NoError(t, err)
			if !typeID.Equal(OIDPermanentIdentifier) {
				continue
			}
			var wrapped asn1.RawValue
			_, err = asn1.Unmarshal(value, &wrapped)
			require.NoError(t, err)
			var permanent TCGPermanentIdentifier
			_, err = asn1.Unmarshal(wrapped.Bytes, &permanent)
			require.NoError(t, err)
			return permanent.IdentifierValue, permanent.Assigner
		}
	}
	t.Fatal("the AK certificate carries no permanentIdentifier")
	return "", nil
}
