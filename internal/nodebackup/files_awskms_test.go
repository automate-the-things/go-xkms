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

//go:build awskms

package nodebackup

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// kmsEndpoint serves the AWS KMS calls that provision a seal key: the account
// holds no key until CreateKey made one.
func kmsEndpoint(t *testing.T) string {
	t.Helper()
	const key = `{"KeyMetadata":{"KeyId":"node-seal-cmk"}}`
	var created atomic.Bool
	kms := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		answer := `{}`
		switch action := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService."); {
		case action == "CreateKey":
			created.Store(true)
			answer = key
		case action == "DescribeKey" && created.Load():
			answer = key
		case action == "CreateAlias":
		default:
			w.WriteHeader(http.StatusBadRequest)
			answer = `{"__type":"NotFoundException"}`
		}
		_, err := io.WriteString(w, answer)
		assert.NoError(t, err)
	}))
	t.Cleanup(kms.Close)
	return kms.URL
}

// TestInventory_CloudNodeSeal resolves the awskms node seal, which keeps the
// metadata of the key it creates under the data directory.
func TestInventory_CloudNodeSeal(t *testing.T) {
	presealed := func(context.Context, string) ([]byte, error) {
		return []byte(`{"access_key_id":"test","secret_access_key":"test"}`), nil
	}
	dataDir := t.TempDir()
	resolved, err := embeddednode.ResolveNodeSeal(&config.Config{
		Datastore: config.DatastoreConfig{Path: dataDir},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: string(seal.StrategyAWSKMS)},
		Backends: config.BackendsConfig{
			AWSKMS: &config.AWSKMSConfig{Region: "us-east-1", Endpoint: kmsEndpoint(t), CredentialSource: "preseal"},
		},
	}, slog.New(slog.DiscardHandler), presealed)
	require.NoError(t, err)
	require.NoError(t, resolved.Close())

	entries, err := Collect(dataDir)
	require.NoError(t, err)
	assert.Equal(t, []Entry{{Name: "node-seal", Class: Carried, Dir: true}}, entries)
}
