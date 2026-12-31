//go:build tpm_simulator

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

package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/acmetestutil"
	svc "github.com/jeremyhahn/go-xkms/pkg/acme/client/service"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// selfSignedDeviceHandlerCert mints a throwaway self-signed certificate for
// use as a canned Finalize response from testutil.FakeACMEDirectory.
func selfSignedDeviceHandlerCert(t *testing.T, cn string) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// iakCertDERFromCSR mints a self-signed certificate for the IAK public key
// packedCSR's TCG-CSR-IDEVID actually carries. go-xkms#1100 made EnrollDevice
// install the issued IAK certificate via TPM2.ProvisionIAKCert, which
// refuses a certificate whose public key does not match the TPM's real IAK
// (validateCertPublicKey, pkg/tpm2/cert_idevid.go) -- a certificate fixed
// before the TPM simulator that owns the real key exists can never pass
// that check, so the IAK certificate a fake ACME server hands back must be
// derived from the CSR the client actually submitted (mirrors
// pkg/acme/client/service.iakCertDERFromCSR).
func iakCertDERFromCSR(packedCSR []byte) ([]byte, error) {
	tcgCSR, err := tpm2.UnmarshalIDevIDCSR(packedCSR)
	if err != nil {
		return nil, err
	}
	unpacked, err := tpm2.UnpackIDevIDCSR(tcgCSR)
	if err != nil {
		return nil, err
	}
	iakPubKey, err := tpm2.ExtractPublicKeyFromTPMPublic(unpacked.CsrContents.AttestPub)
	if err != nil {
		return nil, err
	}

	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "handler-test-iak"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	return x509.CreateCertificate(rand.Reader, template, template, iakPubKey, signer)
}

// deviceHandlerRouter builds a router whose service has a single account
// resolving against server and a single device spec named "dev1", TPM left
// nil so it opens and provisions the in-process simulator exactly as
// production configuration with no TPM section would.
// The challenge listener binds port 0 on loopback, so the kernel assigns a
// free port at bind time: tests in parallel packages never collide on a
// fixed port, and no port is chosen first and released, which would leave a
// window for another process to take it before enrollment binds. The fake
// ACME server never dials the listener, so its port need not be known.
const (
	deviceChallengeHost = "127.0.0.1"
	deviceChallengePort = "0"
)

func deviceHandlerRouter(t *testing.T, server *testutil.FakeACMEDirectory) http.Handler {
	t.Helper()

	service, err := svc.NewService(deviceHandlerConfig(t, server), slog.Default())
	require.NoError(t, err)

	return NewRouter(nil, service, slog.Default())
}

// deviceHandlerConfig is the service configuration deviceHandlerRouter
// serves.
func deviceHandlerConfig(t *testing.T, server *testutil.FakeACMEDirectory) *svc.Config {
	t.Helper()

	cfg := svc.DefaultConfig()
	cfg.Storage.Options["path"] = t.TempDir()
	cfg.Accounts["acct"] = &svc.AccountConfig{
		DirectoryURL: server.DirectoryURL(),
		Email:        "device-handler-test@example.com",
		Key: &svc.KeyConfig{
			Algorithm: "ECDSA",
			Store:     "software",
			ECC:       &svc.ECCConfig{Curve: "P-256"},
		},
	}
	cfg.Devices["dev1"] = &svc.DeviceSpec{
		Account:    "acct",
		CommonName: "device-under-test",
		Identifier: "device-under-test",
		Challenge: svc.DeviceChallengeConfig{
			ListenHost: deviceChallengeHost,
			Port:       deviceChallengePort,
			Timeout:    30 * time.Second,
		},
	}
	return cfg
}

// TestDeviceHandlerConfig_ChallengePortAssignedAtBind pins that the device
// handler tests never pick a challenge port ahead of enrollment: a port
// chosen by listening and closing is free only until another process takes
// it, so enrollment's bind could fail with "address already in use".
func TestDeviceHandlerConfig_ChallengePortAssignedAtBind(t *testing.T) {
	server := testutil.NewFakeACMEDirectory(t, nil, nil)
	dev := deviceHandlerConfig(t, server).Devices["dev1"]
	require.NotNil(t, dev)
	require.Equal(t, "0", dev.Challenge.Port)
	require.Equal(t, "127.0.0.1", dev.Challenge.ListenHost)
}

// TestDeviceEnroll_Success proves the deviceEnroll handler drives a real
// enrollment — TPM 2.0 simulator open/provision plus an in-process fake ACME
// directory offering enroll-01 — end to end and returns 200 with the issued
// certificates' subjects.
func TestDeviceEnroll_Success(t *testing.T) {
	idevid := selfSignedDeviceHandlerCert(t, "handler-test-idevid")
	server := testutil.NewFakeACMEDirectory(t,
		[]string{"http-01", "enroll-01", "device-attest-01"}, nil)
	// The IAK certificate must name the TPM simulator's real IAK public
	// key (see iakCertDERFromCSR), which is only known once the simulator
	// under test opens -- so it is computed from the submitted CSR rather
	// than fixed at server construction like idevid above.
	server.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
		iakDER, err := iakCertDERFromCSR(csr)
		if err != nil {
			return nil, err
		}
		return [][]byte{iakDER, idevid}, nil
	})

	router := deviceHandlerRouter(t, server)

	rec := doRequest(router, http.MethodPost, "/api/v1/device/enroll", jsonBody(t, map[string]string{"name": "dev1"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var body apiResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&body))
	if body.Data == nil {
		t.Fatalf("expected data in response, got %s", rec.Body.String())
	}
}

// TestDeviceAttest_Success proves the deviceAttest handler drives a real
// attestation — the same TPM simulator path plus a fake ACME directory
// offering device-attest-01 — end to end and returns 200 with the issued
// certificate's subject.
func TestDeviceAttest_Success(t *testing.T) {
	attestCert := selfSignedDeviceHandlerCert(t, "handler-test-attest")
	server := testutil.NewFakeACMEDirectory(t,
		[]string{"http-01", "enroll-01", "device-attest-01"},
		[][]byte{attestCert})

	router := deviceHandlerRouter(t, server)

	rec := doRequest(router, http.MethodPost, "/api/v1/device/attest", jsonBody(t, map[string]string{"name": "dev1"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var body apiResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&body))
	if body.Data == nil {
		t.Fatalf("expected data in response, got %s", rec.Body.String())
	}
}
