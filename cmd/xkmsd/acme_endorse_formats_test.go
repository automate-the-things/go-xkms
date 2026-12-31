package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	endorse01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
)

const (
	// unitHardwareFormat is a hardware-root format no xkmsd composes.
	unitHardwareFormat format.Name = "unit-hardware"
	// unitHardwareID is the device the factory record of the test names.
	unitHardwareID = "unit-0001"
)

// answerEndorse01 starts srv's ACME server from acmeCfg, answers one
// endorse-01 challenge with evidence in the format name, and returns the
// server's log, which states why the answer was refused. No answer is
// accepted: none completes the activation of the endorsement key.
func answerEndorse01(t *testing.T, srv *server.Server, acmeCfg *config.ACMEConfig, name format.Name) string {
	t.Helper()
	port := strconv.Itoa(freeLoopbackPort(t))
	acmeCfg.HTTPSAddr = "127.0.0.1:" + port
	acmeCfg.ExternalURL = "https://acme.example.com:" + port
	var log lockedLog
	as, err := startACMEServer(srv, &config.Config{ACME: acmeCfg}, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatalf("startACMEServer: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = as.Shutdown(ctx)
	})
	client := newACMEClient(t, as, acmeCfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	account, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil {
		t.Fatalf("new-account: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ek, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	identifier := base64.RawURLEncoding.EncodeToString(ek)
	bindFactoryRecord(t, as, path.Base(account.URI), ek)

	order, err := client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: common.AuthzTypePermanentIdentifier, Value: identifier}})
	if err != nil {
		t.Fatalf("new-order: %v", err)
	}
	authz, err := client.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	var chal *acme.Challenge
	for _, c := range authz.Challenges {
		if c.Type == common.ChallengeTypeEndorse01 {
			chal = c
		}
	}
	if chal == nil {
		t.Fatalf("challenges = %+v, want endorse-01 among them", authz.Challenges)
	}
	chal.Payload, err = json.Marshal(endorse01.Evidence{
		Format:   string(name),
		Evidence: base64.RawURLEncoding.EncodeToString([]byte("evidence")),
		Key:      identifier,
	})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if _, err = client.Accept(ctx, chal); err == nil {
		_, err = client.WaitAuthorization(ctx, authz.URI)
	}
	if err == nil {
		t.Fatal("endorse-01 was accepted without an activated endorsement key")
	}
	return log.String()
}

// bindFactoryRecord stores the factory record of the device that holds ek and
// binds the ACME account accountID to it.
func bindFactoryRecord(t *testing.T, as *acmeServer, accountID string, ek []byte) {
	t.Helper()
	ctx := t.Context()
	id, err := strconv.ParseUint(accountID, 10, 64)
	if err != nil {
		t.Fatalf("account ID %q: %v", accountID, err)
	}
	digest := sha256.Sum256(ek)
	bindings, err := as.StorageFactory().ExternalAccountBindingDAO()
	if err != nil {
		t.Fatalf("ExternalAccountBindingDAO: %v", err)
	}
	if err := bindings.Save(ctx, &entities.ExternalAccountBinding{
		ID:           "unit-kid",
		MACKey:       "unit-mac-key",
		MACAlgorithm: "HS256",
		AccountID:    id,
		Purpose:      entities.EABPurposeEndorse01,
		Status:       entities.EABStatusUsed,
		CreatedAt:    time.Now(),
		DeviceInfo:   &entities.EABDeviceInfo{HardwareID: unitHardwareID, EKPublicKeyHash: hex.EncodeToString(digest[:])},
	}); err != nil {
		t.Fatalf("save binding: %v", err)
	}
	accounts, err := as.StorageFactory().AccountDAO()
	if err != nil {
		t.Fatalf("AccountDAO: %v", err)
	}
	account, err := accounts.Get(ctx, id)
	if err != nil {
		t.Fatalf("read account: %v", err)
	}
	account.ExternalAccountBinding = map[string]interface{}{"kid": "unit-kid"}
	if err := accounts.Save(ctx, account); err != nil {
		t.Fatalf("save account: %v", err)
	}
}

// TestStartACMEServer_EndorseUsesTheAppraisersFormats proves endorse-01 checks
// hardware evidence by the registry the server's attestation appraiser holds,
// whether or not device-attest-01 is offered: a hardware-root format added to
// that registry verifies the evidence, and one it lacks is unknown.
func TestStartACMEServer_EndorseUsesTheAppraisersFormats(t *testing.T) {
	challenges := func(t *testing.T, deviceAttest bool) *config.ACMEConfig {
		t.Helper()
		if deviceAttest {
			cfg := deviceAttestConfig(t).ACME
			cfg.Challenges.Endorse01 = true
			return cfg
		}
		cfg := acmeSuccessConfig(t)
		cfg.Challenges = config.ACMEChallengesConfig{Endorse01: true}
		return cfg
	}

	for name, deviceAttest := range map[string]bool{"endorse-01 alone": false, "beside device-attest-01": true} {
		t.Run(name, func(t *testing.T) {
			srv, _ := newEmbeddedQRDBServerWithCA(t)
			root, _ := newTestRoot(t, "Unit Hardware Root")
			if err := srv.XKMSService().TrustRootStore().Add(t.Context(), root,
				&truststore.AddCertificateOptions{Purpose: truststore.PurposeHardwareRoot}); err != nil {
				t.Fatalf("add hardware root: %v", err)
			}
			formats := testFormats(t)
			verified := make(chan struct{}, 1)
			if err := formats.Register(format.Entry{
				Name:         unitHardwareFormat,
				Class:        "unit",
				RootPurposes: []string{string(truststore.PurposeHardwareRoot)},
				Claims:       map[string]claims.Class{"ak_certificate_pem": claims.ClassEndorsed},
				Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
					verified <- struct{}{}
					return &format.Result{Detail: format.HardwareRoot{Device: unitHardwareID}}, nil
				}),
			}); err != nil {
				t.Fatalf("Register: %v", err)
			}
			srv.XKMSService().SetAttestationAppraiser(testAppraiser(t, appraisal.WithFormats(formats)))

			got := answerEndorse01(t, srv, challenges(t, deviceAttest), unitHardwareFormat)

			select {
			case <-verified:
			default:
				t.Fatalf("the appraiser's %s format did not verify the evidence; log = %s", unitHardwareFormat, got)
			}
			if strings.Contains(got, "endorse-01 evidence refused") {
				t.Fatalf("log = %s, want the evidence accepted", got)
			}
		})
	}

	t.Run("a format the registry lacks is unknown", func(t *testing.T) {
		srv, _ := newEmbeddedQRDBServerWithCA(t)
		srv.XKMSService().SetAttestationAppraiser(testAppraiser(t, appraisal.WithFormats(format.NewRegistry())))
		if got := answerEndorse01(t, srv, challenges(t, false), "tpm"); !strings.Contains(got, "unknown evidence format tpm") {
			t.Fatalf("log = %s, want tpm unknown to an empty registry", got)
		}
	})
}

// TestStartACMEServer_EndorseWithoutAnAppraiserRegistry proves a server that
// does not offer device-attest-01 starts when its appraiser holds no registry,
// and endorse-01 then checks the formats xkmsd composes.
func TestStartACMEServer_EndorseWithoutAnAppraiserRegistry(t *testing.T) {
	for name, a := range map[string]*appraisal.Appraiser{
		"no appraiser":                    nil,
		"an appraiser without a registry": testAppraiser(t),
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := newEmbeddedQRDBServerWithCA(t)
			srv.XKMSService().SetAttestationAppraiser(a)
			cfg := acmeSuccessConfig(t)
			cfg.Challenges = config.ACMEChallengesConfig{Endorse01: true}
			got := answerEndorse01(t, srv, cfg, "tpm")
			if !strings.Contains(got, "evidence format tpm is not a hardware-root format") {
				t.Fatalf("log = %s, want the composed tpm format refused as no hardware-root format", got)
			}
		})
	}
}
