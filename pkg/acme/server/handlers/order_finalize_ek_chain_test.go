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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ekChainModel  = "xkms-node"
	ekChainSerial = "SN-2258"
	ekChainEKName = "ek-" + ekChainSerial
)

// ekChainRun is what one enroll-01 finalize left behind.
type ekChainRun struct {
	err error
	// signed says whether the CA was asked to sign.
	signed bool
	// preHookEK and finalizeHookEK are the EK certificates the pre-issuance
	// and the finalize hooks received, one entry per call.
	preHookEK, finalizeHookEK []*x509.Certificate
	// preSignHookEK are those the pre-sign extension hook received.
	preSignHookEK []*x509.Certificate
	// auditedEK is the EK name of each enrollment in the audit trail.
	auditedEK []any
	// issued is the number of issued certificates in the audit trail.
	issued int
}

// finalizeWithEKCert finalizes an enroll-01 order whose TCG-CSR-IDEVID carries
// ekCert as its EK certificate field. withPreHook registers a pre-issuance hook.
func finalizeWithEKCert(t *testing.T, ekCert []byte, withPreHook bool) ekChainRun {
	t.Helper()

	service, _, cleanup := setupTestService(t)
	t.Cleanup(cleanup)
	trail := newAuditTrail(t, config.ACMEAuditConfig{})
	service.SetAuditLogger(trail.logger)

	deviceName := ekChainModel + "-" + ekChainSerial
	enrollCA := &tcgEnrollmentCA{
		iakDER:    selfSignedDER(t, ca.IAKCommonName(ekChainModel, ekChainSerial), big.NewInt(41), 30*24*time.Hour),
		idevidDER: selfSignedDER(t, deviceName, big.NewInt(42), 60*24*time.Hour),
	}
	setCA(t, service, enrollCA)

	var run ekChainRun
	if withPreHook {
		service.params.PreIssuanceHooks = NewPreIssuanceHookRegistry()
		service.params.PreIssuanceHooks.Register(func(ctx *PreIssuanceHookContext) error {
			run.preHookEK = append(run.preHookEK, ctx.TCGData.EKCertificate)
			return nil
		})
	}
	service.preSignHooks = NewOrderPreSignHookRegistry()
	service.preSignHooks.Register(func(ctx *OrderPreSignHookContext) ([]pkix.Extension, error) {
		run.preSignHookEK = append(run.preSignHookEK, ctx.TCGData.EKCertificate)
		return nil, nil
	})
	service.params.OrderFinalizeHooks = NewOrderFinalizeHookRegistry()
	service.params.OrderFinalizeHooks.Register(func(ctx *OrderFinalizeHookContext) error {
		run.finalizeHookEK = append(run.finalizeHookEK, ctx.TCGData.EKCertificate)
		return nil
	})

	account := createTestAccount(t, service, generateTestKey(t))
	order := &entities.ACMEOrder{
		ID:        2258,
		AccountID: account.ID,
		Status:    common.StatusReady,
		Identifiers: []entities.ACMEIdentifier{
			{Type: common.AuthzTypePermanentIdentifier, Value: deviceName},
		},
	}
	req := httptest.NewRequest("POST", service.baseRESTURI+"/acme/order/2258/finalize", nil)

	_, _, _, _, run.err = service.finalizeTCGCSR("198.51.100.24:4444",
		packTCGCSR(t, ekChainModel, ekChainSerial, ekCert), req, account, order, nil)

	run.signed = enrollCA.idevidCN != ""
	require.NoError(t, trail.logger.Flush())
	for _, event := range trail.events(t, "event_type=TPM_ENROLLMENT").Items {
		run.auditedEK = append(run.auditedEK, event.Details["ek_cert"])
	}
	run.issued = trail.events(t, "event_type=CERTIFICATE_ISSUED").Total
	return run
}

// ekLeafAndIntermediate issues an EK certificate under an intermediate.
func ekLeafAndIntermediate(t *testing.T) (leaf, intermediate []byte) {
	t.Helper()

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ekKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	notBefore := time.Now().Add(-time.Minute)
	issuer := &x509.Certificate{
		SerialNumber:          big.NewInt(51),
		Subject:               pkix.Name{CommonName: "ek-intermediate"},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	intermediate, err = x509.CreateCertificate(rand.Reader, issuer, issuer, issuerKey.Public(), issuerKey)
	require.NoError(t, err)

	ek := &x509.Certificate{
		SerialNumber:          big.NewInt(52),
		Subject:               pkix.Name{CommonName: ekChainEKName},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	leaf, err = x509.CreateCertificate(rand.Reader, ek, issuer, ekKey.Public(), issuerKey)
	require.NoError(t, err)
	return leaf, intermediate
}

// TestFinalizeTCGCSR_ReadsEKCertificateAsTheChallengeDoes verifies that an
// enroll-01 order finalizes with either form of the EK certificate field that
// the challenge accepts, and that the hooks and the audit trail get the EK
// certificate itself and never its issuer.
func TestFinalizeTCGCSR_ReadsEKCertificateAsTheChallengeDoes(t *testing.T) {
	leaf, intermediate := ekLeafAndIntermediate(t)

	forms := []struct {
		name   string
		ekCert []byte
	}{
		{"PEM bundle of leaf and intermediate", slices.Concat(encodeCertificatePEM(leaf), encodeCertificatePEM(intermediate))},
		{"single DER certificate", leaf},
	}
	for _, form := range forms {
		for _, withPreHook := range []bool{true, false} {
			name := form.name + ", no pre-issuance hook"
			if withPreHook {
				name = form.name + ", pre-issuance hook"
			}
			t.Run(name, func(t *testing.T) {
				run := finalizeWithEKCert(t, form.ekCert, withPreHook)
				require.NoError(t, run.err)
				assert.True(t, run.signed)

				if withPreHook {
					require.Len(t, run.preHookEK, 1)
					assert.Equal(t, leaf, run.preHookEK[0].Raw, "the pre-issuance hook gets the leaf")
				}
				require.Len(t, run.preSignHookEK, 1)
				require.NotNil(t, run.preSignHookEK[0], "the pre-sign hook gets an EK certificate")
				assert.Equal(t, leaf, run.preSignHookEK[0].Raw, "the pre-sign hook gets the leaf")
				require.Len(t, run.finalizeHookEK, 1)
				assert.Equal(t, leaf, run.finalizeHookEK[0].Raw, "the finalize hook gets the leaf")
				assert.Equal(t, []any{ekChainEKName}, run.auditedEK, "the audit trail names the leaf")
				assert.Equal(t, 1, run.issued)
			})
		}
	}
}

// TestFinalizeTCGCSR_UnreadableEKCertificateSignsNothing verifies that an EK
// certificate that cannot be read refuses the order as a bad CSR before the CA
// is asked to sign: certificates signed and then withheld would exist without
// a client that holds them.
func TestFinalizeTCGCSR_UnreadableEKCertificateSignsNothing(t *testing.T) {
	leaf, _ := ekLeafAndIntermediate(t)
	garbage := []byte("not a certificate")

	for name, ekCert := range map[string][]byte{
		"bytes that are no certificate": garbage,
		"no certificate at all":         {},
		"PEM leaf that is none":         encodeCertificatePEM(garbage),
		"PEM intermediate that is none": slices.Concat(encodeCertificatePEM(leaf), encodeCertificatePEM(garbage)),
	} {
		t.Run(name, func(t *testing.T) {
			run := finalizeWithEKCert(t, ekCert, false)

			var problem *entities.Error
			require.ErrorAs(t, run.err, &problem)
			assert.Equal(t, common.BadCSR("").Type, problem.Type)
			assert.False(t, run.signed, "the CA must not be asked to sign")
			assert.Empty(t, run.preSignHookEK)
			assert.Empty(t, run.finalizeHookEK)
			assert.Empty(t, run.auditedEK)
			assert.Zero(t, run.issued)
		})
	}
}
