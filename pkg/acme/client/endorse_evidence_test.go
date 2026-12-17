//go:build codec_json

// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
	"gopkg.in/yaml.v3"

	endorse01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
)

// The client reads the endorse-01 nonce from the authorization and answers
// with the evidence its source produced over exactly that nonce.
func TestEndorseEvidencePayload_BindsTheChallengeNonce(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuerTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "endorse test issuer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuerTmpl, issuerTmpl, issuerKey.Public(), issuerKey)
	require.NoError(t, err)
	issuerCert, err := x509.ParseCertificate(issuerDER)
	require.NoError(t, err)
	server := startAttestingServer(t, issuerCert, issuerKey, func(p *handlers.Params) {
		p.EndorseEABOptional = true
		p.AttestingVerifiers = map[string]common.AttestingVerifier{
			common.ChallengeTypeEndorse01: handlers.NewEndorseVerifier(),
		}
	})
	client := newDeviceAttestRoundTripClient(t, server)
	ctx := context.Background()

	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(ek.Public())
	require.NoError(t, err)
	identifier := base64.RawURLEncoding.EncodeToString(der)

	order, err := client.authorizeOrder(ctx, []acme.AuthzID{{Type: string(AuthzTypePermanentIdentifier), Value: identifier}})
	require.NoError(t, err)
	require.Len(t, order.AuthzURLs, 1)
	authz, err := client.client.GetAuthorization(ctx, order.AuthzURLs[0])
	require.NoError(t, err)
	var challengeURL string
	for _, ch := range authz.Challenges {
		if ch.Type == "endorse-01" {
			challengeURL = ch.URI
		}
	}
	require.NotEmpty(t, challengeURL, "endorse-01 is offered")

	var seen []byte
	source := func(_ context.Context, nonce []byte) (string, []byte, error) {
		seen = nonce
		return "test-hardware", append([]byte("evidence:"), nonce...), nil
	}
	payload, err := client.endorseEvidencePayload(ctx, order.AuthzURLs[0], challengeURL, identifier, source)
	require.NoError(t, err)

	assert.Len(t, seen, endorse01.NonceSize, "the source is handed the raw challenge nonce")
	var answer endorse01.Evidence
	require.NoError(t, json.Unmarshal(payload, &answer))
	assert.Equal(t, "test-hardware", answer.Format)
	assert.Equal(t, identifier, answer.Key)
	evidence, err := answer.Payload()
	require.NoError(t, err)
	assert.Equal(t, append([]byte("evidence:"), seen...), evidence)
}

// The evidence callback is runtime-only, like TPMModule: a configuration
// carrying one still serializes, and the round trip keeps the settings
// (#3265).
func TestEnrollmentConfig_EvidenceCallbackDoesNotBreakSerialization(t *testing.T) {
	cfg := EnrollmentConfig{
		Challenge: "endorse-01",
		IPAddress: "192.0.2.7",
		Evidence: func(context.Context, []byte) (string, []byte, error) {
			return "edgelock", []byte("evidence"), nil
		},
	}

	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "Evidence")
	var fromJSON EnrollmentConfig
	require.NoError(t, json.Unmarshal(raw, &fromJSON))
	assert.Equal(t, cfg.IPAddress, fromJSON.IPAddress)
	assert.Nil(t, fromJSON.Evidence)

	rawYAML, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	var fromYAML EnrollmentConfig
	require.NoError(t, yaml.Unmarshal(rawYAML, &fromYAML))
	assert.Equal(t, cfg.IPAddress, fromYAML.IPAddress)
	assert.Nil(t, fromYAML.Evidence)
}
