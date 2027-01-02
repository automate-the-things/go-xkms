//go:build codec_json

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

package handlers

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rolloverCA is a CA whose cluster issuer changed its key: its older key
// signed the certificate of the newer one, so that certificate names itself as
// its issuer and is no root.
type rolloverCA struct {
	*tcgEnrollmentCA
	signer             crypto.Signer
	newer, older, root *x509.Certificate

	bundle []*x509.Certificate // listed by CABundle
	stored *x509.Certificate   // found under the cluster issuer's name, if any
}

func (c *rolloverCA) IssuerForIdentity(context.Context, string) (crypto.Signer, *x509.Certificate, error) {
	return c.signer, c.newer, nil
}

func (c *rolloverCA) CABundle() ([]byte, error) {
	var bundle []byte
	for _, cert := range c.bundle {
		bundle = append(bundle, encodeCertificatePEM(cert.Raw)...)
	}
	return bundle, nil
}

func (c *rolloverCA) Certificate(_ context.Context, attrs *types.KeyAttributes) (*x509.Certificate, error) {
	if c.stored == nil || attrs.CN != clusterIssuerCN {
		return nil, ca.ErrCertificateNotFound
	}
	return c.stored, nil
}

// newRolloverCA returns a rolloverCA in front of inner, with an empty bundle
// and an empty store.
func newRolloverCA(t *testing.T, inner *tcgEnrollmentCA) *rolloverCA {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	serial := int64(0)
	issue := func(cn string, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) *x509.Certificate {
		serial++
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	rootKey, olderKey, newerKey := newKey(), newKey(), newKey()
	c := &rolloverCA{tcgEnrollmentCA: inner, signer: newerKey}
	c.root = issue("Finalize Issuance Test CA", nil, &rootKey.PublicKey, rootKey)
	c.older = issue(clusterIssuerCN, c.root, &olderKey.PublicKey, rootKey)
	c.newer = issue(clusterIssuerCN, c.older, &newerKey.PublicKey, olderKey)
	require.Equal(t, c.newer.RawSubject, c.newer.RawIssuer)
	return c
}

// TestClusterMemberEnrollment_IssuerKeyRollover finalizes a member's order
// while the cluster issuer's certificate is signed by its older key. The
// delivered chain runs through the older certificate to the root. Without that
// certificate nothing is signed and nothing is stored.
func TestClusterMemberEnrollment_IssuerKeyRollover(t *testing.T) {
	tests := map[string]struct {
		arrange  func(*rolloverCA)
		complete bool
	}{
		"parent in the bundle": {
			arrange:  func(c *rolloverCA) { c.bundle = []*x509.Certificate{c.newer, c.older, c.root} },
			complete: true,
		},
		"parent in the store": {
			arrange:  func(c *rolloverCA) { c.bundle, c.stored = []*x509.Certificate{c.root}, c.older },
			complete: true,
		},
		"store returns the certificate itself": {
			arrange: func(c *rolloverCA) { c.bundle, c.stored = []*x509.Certificate{c.newer, c.root}, c.newer },
		},
		"parent nowhere": {
			arrange: func(c *rolloverCA) { c.bundle = []*x509.Certificate{c.root} },
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			setup := newEnrollFinalizeSetup(t, common.ChallengeTypeEnroll01, true)
			issuer := newRolloverCA(t, setup.enrollCA)
			tt.arrange(issuer)
			setCA(t, setup.service, issuer)
			setup.service.clusterCACN = clusterIssuerCN

			resp := setup.finalize(t, packTCGCSRWithAttestKey(t, enrollProdModel, enrollProdSerial, setup.activatedEK, setup.activatedIAK))

			stored := storedCertificates(t, setup.service)
			if !tt.complete {
				assert.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
				setup.assertStillReady(t)
				assert.Empty(t, stored)
				return
			}
			require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
			require.Len(t, stored, 1)
			chain := parsePEMChain(t, []byte(stored[0].PEM))
			require.Len(t, chain, 5, "two device certificates, then the issuer's path")
			for i, want := range []*x509.Certificate{issuer.newer, issuer.older, issuer.root} {
				assert.True(t, want.Equal(chain[2+i]), "path certificate %d", i)
			}
		})
	}
}

// storedCertificates returns the certificates service has stored.
func storedCertificates(t *testing.T, service *RestService) []*entities.ACMECertificate {
	t.Helper()
	certDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	page, err := certDAO.Page(context.Background(), qrdbsdk.PageQuery{PageSize: 100})
	require.NoError(t, err)
	return page.Entities
}
