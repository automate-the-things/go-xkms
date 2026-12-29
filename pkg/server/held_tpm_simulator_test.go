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

//go:build tpm_simulator && awskms

package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicraft/pkg/seal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	xkmsseal "github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// awsSealAccount is an AWS account on the loopback interface that creates one
// key and encrypts under it. It keeps the signature of every encrypt request.
func awsSealAccount(t *testing.T) (endpoint string, encrypts <-chan string) {
	t.Helper()
	signed := make(chan string, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch _, operation, _ := strings.Cut(r.Header.Get("X-Amz-Target"), "."); operation {
		case "CreateKey":
			_, _ = io.WriteString(w, `{"KeyMetadata":{"KeyId":"seal-key"}}`)
		case "CreateAlias":
		case "Encrypt":
			signed <- r.Header.Get("Authorization")
			_, _ = io.WriteString(w, `{"KeyId":"seal-key","CiphertextBlob":"c2VhbGVk"}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"NotFoundException"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, signed
}

// TestReadPresealed_SharesTheTPMTheServerHolds proves a cloud node seal and
// the cloud platform sealer read their credential from the pre-barrier store
// while the tpm2 key backend has the TPM open, and again after it closed.
// A second open of the TPM hangs, so each step has a deadline.
func TestReadPresealed_SharesTheTPMTheServerHolds(t *testing.T) {
	const secretName = "platform/awskms-credential"
	ctx := context.Background()
	endpoint, encrypts := awsSealAccount(t)
	cfg := &config.Config{
		Datastore: config.DatastoreConfig{Mode: "standalone", Path: t.TempDir()},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: string(xkmsseal.StrategyAWSKMS)},
		Backends: config.BackendsConfig{
			TPM2:   &config.TPM2Config{Enabled: true, UseSimulator: true},
			AWSKMS: &config.AWSKMSConfig{Region: "us-east-1", Endpoint: endpoint, CredentialSource: "preseal"},
		},
	}
	s := newMinimalServer(t, cfg)
	store, closeStore, err := embeddednode.OpenPreseal(cfg, s.logger)
	require.NoError(t, err)
	require.NoError(t, store.Put(ctx, secretName, []byte(`{"access_key_id":"sealed-key","secret_access_key":"sealed-secret"}`)))
	require.NoError(t, closeStore())

	require.NoError(t, s.resolveNodeSeal())
	openInMemoryDatastore(t, s)
	s.keyProviders = map[string]types.KeyProvider{}
	require.NoError(t, s.initTPM2Backend())
	tpm := s.keyProviders["tpm2"]
	require.Same(t, tpm, s.heldTPM.backend)

	use := func(step string) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, err := s.nodeSealStrategy.SealRootKey(ctx, make([]byte, 32), seal.Credentials{})
			assert.NoError(t, err, step)
			secret, err := readPlatformPreseal(s, ctx, secretName)
			assert.NoError(t, err, step)
			assert.Contains(t, string(secret), "sealed-key", step)
		}()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatalf("%s: the credential was not read", step)
		}
		require.NotEmpty(t, encrypts, step)
		assert.Contains(t, <-encrypts, "Credential=sealed-key/", step)
	}
	use("while the tpm2 backend holds the TPM")

	s.heldTPM.release(tpm)
	require.NoError(t, tpm.Close())
	require.Nil(t, s.heldTPM.backend)
	use("after the tpm2 backend closed the TPM")
}
