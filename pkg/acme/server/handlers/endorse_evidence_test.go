//go:build codec_json

// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	endorse01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
)

// testHardwareFormat is a test-only evidence format: a device certificate
// chained to a hardware-root anchor, and the device key's signature over the
// challenge nonce. The device it names is the certificate's common name.
const testHardwareFormat format.Name = "test-hardware"

type testHardwareEvidence struct {
	Cert      []byte `json:"cert"`
	Signature []byte `json:"sig"`
}

func testHardwareEntry() format.Entry {
	return format.Entry{
		Name:         testHardwareFormat,
		Class:        "test",
		RootPurposes: []string{string(truststore.PurposeHardwareRoot)},
		Claims:       map[string]claims.Class{"ak_certificate_pem": claims.ClassEndorsed},
		Verifier: format.VerifierFunc(func(_ context.Context, ev format.Evidence) (*format.Result, error) {
			body, ok := ev.Body.(format.HardwareRoot)
			if !ok || len(body.Anchors) == 0 {
				return nil, errors.New("test-hardware: no anchors")
			}
			var in testHardwareEvidence
			if err := json.Unmarshal(body.Payload, &in); err != nil {
				return nil, fmt.Errorf("test-hardware: %w", err)
			}
			cert, err := x509.ParseCertificate(in.Cert)
			if err != nil {
				return nil, fmt.Errorf("test-hardware: %w", err)
			}
			roots := x509.NewCertPool()
			for _, a := range body.Anchors {
				roots.AddCert(a)
			}
			if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
				return nil, fmt.Errorf("test-hardware: %w", err)
			}
			pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				return nil, errors.New("test-hardware: not an ECDSA key")
			}
			digest := sha256.Sum256(ev.Nonce)
			if !ecdsa.VerifyASN1(pub, digest[:], in.Signature) {
				return nil, errors.New("test-hardware: nonce signature does not verify")
			}
			return &format.Result{Detail: format.HardwareRoot{Device: cert.Subject.CommonName}}, nil
		}),
	}
}

// testHardwareCA is a hardware root and the devices it vouches for.
type testHardwareCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestHardwareCA(t *testing.T) *testHardwareCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test hardware root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testHardwareCA{cert: cert, key: key}
}

type testHardwareDevice struct {
	der []byte
	key *ecdsa.PrivateKey
}

func (ca *testHardwareCA) device(t *testing.T, hardwareID string) *testHardwareDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: hardwareID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	require.NoError(t, err)
	return &testHardwareDevice{der: der, key: key}
}

// evidence signs nonce (the challenge's base64url nonce) for key.
func (d *testHardwareDevice) evidence(t *testing.T, nonce, key string) endorse01.Evidence {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	sig, err := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
	require.NoError(t, err)
	payload, err := json.Marshal(testHardwareEvidence{Cert: d.der, Signature: sig})
	require.NoError(t, err)
	return endorse01.Evidence{
		Format:   string(testHardwareFormat),
		Evidence: base64.RawURLEncoding.EncodeToString(payload),
		Key:      key,
	}
}

// evidenceTenantFactory makes the test storage tenant-aware, so a tenant's
// settings reach the challenge handler.
type evidenceTenantFactory struct {
	storage.Factory
	tenants *mockTenantDAO
}

func (f *evidenceTenantFactory) TenantDAO() (qrdbsdk.GenericDAO[*entities.Tenant], error) {
	return f.tenants, nil
}

func (f *evidenceTenantFactory) ForTenant(string) (storage.Factory, error) { return f, nil }

func (f *evidenceTenantFactory) GetTenantID() string { return "" }

const evidenceHardwareID = "device-0001"

type endorseEvidenceSetup struct {
	*endorseChallengeSetup
	ca     *testHardwareCA
	device *testHardwareDevice
	nonce  string
}

// newEndorseEvidenceSetup builds an endorse-01 challenge whose EAB factory
// record names evidenceHardwareID, a hardware root that vouches for that
// device, and a tenant that waived the evidence unless required.
func newEndorseEvidenceSetup(t *testing.T, required bool) *endorseEvidenceSetup {
	t.Helper()
	setup := newEndorseChallengeSetup(t, hashOf)
	ctx := context.Background()

	eabDAO, err := setup.service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	binding, err := eabDAO.Get(ctx, entities.StringToEntityID("endorse-kid"))
	require.NoError(t, err)
	binding.DeviceInfo.HardwareID = evidenceHardwareID
	require.NoError(t, eabDAO.Save(ctx, binding))

	setup.joinTenant(t, "tenant-evidence", !required)

	ca := newTestHardwareCA(t)
	roots, err := truststore.NewBackendStore(xkmsstorage.NewMemory(), "trust/")
	require.NoError(t, err)
	require.NoError(t, roots.AddCertificateWithOptions(ca.cert, &truststore.AddCertificateOptions{Purpose: truststore.PurposeHardwareRoot}))
	registry := format.NewRegistry()
	require.NoError(t, registry.Register(testHardwareEntry()))
	setup.service.endorseEvidence = &EndorseEvidence{Formats: registry, Roots: roots}

	nonce, err := endorse01.NewNonce()
	require.NoError(t, err)
	setup.authz.Challenges[0].Nonce = nonce
	authzDAO, err := setup.service.storageFactory.AuthorizationDAO(setup.account.ID)
	require.NoError(t, err)
	require.NoError(t, authzDAO.Save(ctx, setup.authz))

	return &endorseEvidenceSetup{
		endorseChallengeSetup: setup,
		ca:                    ca,
		device:                ca.device(t, evidenceHardwareID),
		nonce:                 nonce,
	}
}

// post begins the EK activation and completes it with evidence beside the
// secret (nil: a completion that carries no evidence).
func (e *endorseEvidenceSetup) post(t *testing.T, evidence interface{}) (*httptest.ResponseRecorder, entities.ACMEChallenge) {
	t.Helper()
	resp, _ := e.endorseChallengeSetup.post(t, beginPayload())
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	answer := completePayload(testActivationSecret)
	if evidence != nil {
		raw, err := json.Marshal(evidence)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &answer))
	}
	return e.endorseChallengeSetup.post(t, answer)
}

// reopen puts the stored challenge back to pending, as a retry would find it,
// keeping whatever nonce the store holds. The CA is a new one, so a refusal
// after it is the nonce's and never the consumed activation's.
func (e *endorseEvidenceSetup) reopen(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	authzDAO, err := e.service.storageFactory.AuthorizationDAO(e.account.ID)
	require.NoError(t, err)
	stored, err := authzDAO.Get(ctx, e.authz.ID)
	require.NoError(t, err)
	stored.Status = common.StatusPending
	stored.Challenges[0].Status = common.StatusPending
	stored.Challenges[0].Error = nil
	stored.Challenges[0].EKActivationID = ""
	stored.Challenges[0].EKActivationExpires = ""
	e.service.ca = newActivatingCA()
	require.NoError(t, authzDAO.Save(ctx, stored))
}

func TestEndorse_EvidenceAndRecordMustBothMatch(t *testing.T) {
	t.Run("evidence for the recorded device validates", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)

		resp, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

		require.Equal(t, 200, resp.Code, resp.Body.String())
		assert.Equal(t, common.StatusValid, challenge.Status)
	})

	t.Run("evidence for another device is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		other := setup.ca.device(t, "device-0002")

		_, challenge := setup.post(t, other.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("a record with no hardware identity is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		ctx := context.Background()
		eabDAO, err := setup.service.storageFactory.ExternalAccountBindingDAO()
		require.NoError(t, err)
		binding, err := eabDAO.Get(ctx, entities.StringToEntityID("endorse-kid"))
		require.NoError(t, err)
		binding.DeviceInfo.HardwareID = ""
		require.NoError(t, eabDAO.Save(ctx, binding))

		_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("evidence for another key is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		otherKey, _ := newEndorseEK(t)

		_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, otherKey))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("evidence under an untrusted root is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		rogue := newTestHardwareCA(t).device(t, evidenceHardwareID)

		_, challenge := setup.post(t, rogue.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("evidence over another nonce is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		stale, err := endorse01.NewNonce()
		require.NoError(t, err)

		_, challenge := setup.post(t, setup.device.evidence(t, stale, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("an unknown format is refused by name", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		ev := setup.device.evidence(t, setup.nonce, setup.identifier)
		ev.Format = "no-such-format"

		_, challenge := setup.post(t, ev)

		assert.Equal(t, common.StatusInvalid, challenge.Status)
		require.NotNil(t, challenge.Error)
		assert.Contains(t, fmt.Sprint(challenge.Error), "no-such-format")
	})
}

// TestEndorse_WaivedEABStillMatchesEvidenceToTheRecord proves that when the
// operator waives EAB (Params.EndorseEABOptional), an answer carrying
// evidence is still matched against the account's own validated binding.
func TestEndorse_WaivedEABStillMatchesEvidenceToTheRecord(t *testing.T) {
	t.Run("evidence for the recorded device validates", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, false)
		setup.service.endorseEABRequired = false

		resp, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

		require.Equal(t, 200, resp.Code, resp.Body.String())
		assert.Equal(t, common.StatusValid, challenge.Status)
	})

	t.Run("evidence for another device is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, false)
		setup.service.endorseEABRequired = false
		other := setup.ca.device(t, "device-0002")

		_, challenge := setup.post(t, other.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("an account with no binding is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, false)
		setup.service.endorseEABRequired = false
		setup.account.ExternalAccountBinding = nil
		accountDAO, err := setup.service.storageFactory.AccountDAO()
		require.NoError(t, err)
		require.NoError(t, accountDAO.Save(context.Background(), setup.account))

		_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("a binding of another account is refused", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, false)
		setup.service.endorseEABRequired = false
		ctx := context.Background()
		eabDAO, err := setup.service.storageFactory.ExternalAccountBindingDAO()
		require.NoError(t, err)
		binding, err := eabDAO.Get(ctx, entities.StringToEntityID("endorse-kid"))
		require.NoError(t, err)
		binding.AccountID = setup.account.ID + 1
		require.NoError(t, eabDAO.Save(ctx, binding))

		_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})
}

// Evidence belongs to the completing answer: a begin step that carries it is
// refused, and starts no activation and spends no nonce.
func TestEndorse_BeginWithEvidenceIsRefused(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, true)
	payload := beginPayload()
	payload["evidence"] = "AAAA"

	resp, challenge := setup.endorseChallengeSetup.post(t, payload)

	assert.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Equal(t, common.StatusPending, challenge.Status)
	assert.Equal(t, setup.nonce, challenge.Nonce)
	assert.Zero(t, setup.service.ca.(*activatingCA).began)
}

func TestEndorse_NonceIsUsedOnce(t *testing.T) {
	t.Run("the challenge carries a nonce of NonceSize bytes", func(t *testing.T) {
		nonce, err := endorse01.NewNonce()
		require.NoError(t, err)
		raw, err := base64.RawURLEncoding.DecodeString(nonce)
		require.NoError(t, err)
		assert.Len(t, raw, endorse01.NonceSize)
	})

	t.Run("a failed answer spends the nonce", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		rogue := newTestHardwareCA(t).device(t, evidenceHardwareID)

		_, challenge := setup.post(t, rogue.evidence(t, setup.nonce, setup.identifier))
		require.Equal(t, common.StatusInvalid, challenge.Status)
		assert.Empty(t, challenge.Nonce, "an answered nonce is not kept")

		setup.reopen(t)
		_, challenge = setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))
		assert.Equal(t, common.StatusInvalid, challenge.Status, "good evidence over a spent nonce is refused")
	})

	t.Run("a valid answer spends the nonce", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)

		_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))
		require.Equal(t, common.StatusValid, challenge.Status)
		assert.Empty(t, challenge.Nonce)

		setup.reopen(t)
		_, challenge = setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))
		assert.Equal(t, common.StatusInvalid, challenge.Status, "replayed evidence is refused")
	})
}

func TestEndorse_MissingEvidenceIsRefused(t *testing.T) {
	t.Run("no evidence", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)

		_, challenge := setup.post(t, nil)

		assert.Equal(t, common.StatusInvalid, challenge.Status)
		require.NotNil(t, challenge.Error)
		assert.Contains(t, fmt.Sprint(challenge.Error), "requires hardware evidence")
	})

	t.Run("no verifier configured", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		setup.service.endorseEvidence = nil

		_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("no hardware root in the trust store", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		empty, err := truststore.NewBackendStore(xkmsstorage.NewMemory(), "trust/")
		require.NoError(t, err)
		setup.service.endorseEvidence.Roots = empty

		_, challenge := setup.post(t, setup.device.evidence(t, setup.nonce, setup.identifier))

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})
}

// TestEndorse_BindingAloneIsRefused proves an EAB that names the EK certifies
// no key by itself: only a tenant's own waiver lets it, so neither a tenant
// that said nothing nor an account of no tenant gets through on it.
func TestEndorse_BindingAloneIsRefused(t *testing.T) {
	refused := func(t *testing.T, setup *endorseChallengeSetup) {
		t.Helper()
		_, challenge := setup.run(t)
		assert.Equal(t, common.StatusInvalid, challenge.Status)
		require.NotNil(t, challenge.Error)
		assert.Contains(t, fmt.Sprint(challenge.Error), "requires hardware evidence")
	}

	t.Run("a tenant that did not waive it", func(t *testing.T) {
		setup := newEndorseChallengeSetup(t, hashOf)
		setup.joinTenant(t, "tenant-default", false)
		refused(t, setup)
	})

	t.Run("a tenant with no settings", func(t *testing.T) {
		setup := newEndorseChallengeSetup(t, hashOf)
		tenants := setup.service.storageFactory.(*evidenceTenantFactory).tenants
		require.NoError(t, tenants.Save(context.Background(), &entities.Tenant{ID: "tenant-bare"}))
		setup.setTenant(t, "tenant-bare")
		refused(t, setup)
	})

	t.Run("an account of no tenant", func(t *testing.T) {
		setup := newEndorseChallengeSetup(t, hashOf)
		setup.setTenant(t, "")
		refused(t, setup)
	})
}

func TestEndorse_TenantOptOutAcceptsBindingAlone(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, false)

	resp, challenge := setup.post(t, nil)

	require.Equal(t, 200, resp.Code, resp.Body.String())
	assert.Equal(t, common.StatusValid, challenge.Status)
}

// One tenant's waiver, in the same store, changes nothing for another.
func TestEndorse_OptOutIsPerTenant(t *testing.T) {
	setup := newEndorseEvidenceSetup(t, false)
	setup.joinTenant(t, "tenant-other", false)

	_, challenge := setup.post(t, nil)

	assert.Equal(t, common.StatusInvalid, challenge.Status)
	require.NotNil(t, challenge.Error)
	assert.Contains(t, fmt.Sprint(challenge.Error), "requires hardware evidence")

	setup.reopen(t)
	setup.setTenant(t, "tenant-evidence")
	_, challenge = setup.post(t, nil)
	assert.Equal(t, common.StatusValid, challenge.Status, "the tenant that waived it is still answered")
}

// A waiver lets evidence be left out, not be wrong.
func TestEndorse_OptOutStillRefusesBadEvidence(t *testing.T) {
	bad := map[string]func(*testing.T, *endorseEvidenceSetup) interface{}{
		"another device": func(t *testing.T, s *endorseEvidenceSetup) interface{} {
			return s.ca.device(t, "device-0002").evidence(t, s.nonce, s.identifier)
		},
		"an untrusted root": func(t *testing.T, s *endorseEvidenceSetup) interface{} {
			return newTestHardwareCA(t).device(t, evidenceHardwareID).evidence(t, s.nonce, s.identifier)
		},
		"a format alone": func(*testing.T, *endorseEvidenceSetup) interface{} {
			return map[string]string{"format": string(testHardwareFormat)}
		},
	}
	for name, evidence := range bad {
		t.Run(name, func(t *testing.T) {
			setup := newEndorseEvidenceSetup(t, false)

			_, challenge := setup.post(t, evidence(t, setup))

			assert.Equal(t, common.StatusInvalid, challenge.Status)
		})
	}
}

// TestEndorse_UnresolvedTenantIsRefused proves an account of a named tenant
// whose setting cannot be read is refused endorse-01 rather than let through
// without evidence, and that a tenant store passed as Params.Tenants is the
// one read when the storage factory is not tenant-aware (xkmsd's wiring).
func TestEndorse_UnresolvedTenantIsRefused(t *testing.T) {
	plainFactory := func(setup *endorseEvidenceSetup) *evidenceTenantFactory {
		wrapped := setup.service.storageFactory.(*evidenceTenantFactory)
		setup.service.storageFactory = wrapped.Factory
		return wrapped
	}

	t.Run("no tenant store", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, false)
		plainFactory(setup)

		_, challenge := setup.post(t, nil)

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("a tenant the store does not hold", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, false)
		setup.account.TenantID = "tenant-unknown"
		accountDAO, err := setup.service.storageFactory.AccountDAO()
		require.NoError(t, err)
		require.NoError(t, accountDAO.Save(context.Background(), setup.account))

		_, challenge := setup.post(t, nil)

		assert.Equal(t, common.StatusInvalid, challenge.Status)
	})

	t.Run("the injected tenant store enforces the setting", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, true)
		setup.service.tenants = plainFactory(setup).tenants

		_, challenge := setup.post(t, nil)

		assert.Equal(t, common.StatusInvalid, challenge.Status)
		require.NotNil(t, challenge.Error)
		assert.Contains(t, fmt.Sprint(challenge.Error), "requires hardware evidence")
	})

	t.Run("the injected tenant store with the waiver validates", func(t *testing.T) {
		setup := newEndorseEvidenceSetup(t, false)
		setup.service.tenants = plainFactory(setup).tenants

		resp, challenge := setup.post(t, nil)

		require.Equal(t, 200, resp.Code, resp.Body.String())
		assert.Equal(t, common.StatusValid, challenge.Status)
	})
}
