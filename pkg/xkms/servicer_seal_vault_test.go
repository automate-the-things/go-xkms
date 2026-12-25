//go:build vault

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

package xkms

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/vault"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// transitKeys is a Vault Transit engine that lists, creates and reads keys,
// and whose ciphertext is the plaintext in Vault's envelope.
type transitKeys struct {
	mu    sync.Mutex
	names []interface{}
	types []string
}

func (k *transitKeys) created() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.names)
}

func (k *transitKeys) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const envelope = "vault:v1:"
	k.mu.Lock()
	defer k.mu.Unlock()
	var body map[string]interface{}
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	field := func(name string) string {
		value, _ := body[name].(string)
		return value
	}
	operation, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/transit/"), "/")
	var data map[string]interface{}
	switch {
	case operation == "keys" && name == "":
		data = map[string]interface{}{"keys": k.names}
	case operation == "keys" && body != nil:
		k.names = append(k.names, name)
		k.types = append(k.types, field("type"))
	case operation == "keys":
		data = map[string]interface{}{"name": name, "latest_version": 1}
	case operation == "encrypt":
		data = map[string]interface{}{"ciphertext": envelope + field("plaintext")}
	case operation == "decrypt":
		data = map[string]interface{}{"plaintext": strings.TrimPrefix(field("ciphertext"), envelope)}
	default:
		http.Error(w, "unsupported path", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{"data": data}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// A first Seal without a key ID creates an AES-256 key in Vault Transit
// (#3970).
func TestSeal_VaultDefaultKey(t *testing.T) {
	keys := &transitKeys{names: []interface{}{}}
	server := httptest.NewServer(keys)
	t.Cleanup(server.Close)
	provider, err := vault.NewBackend(&vault.Config{
		Address:     server.URL,
		Token:       "test-token",
		TransitPath: "transit",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	require.NoError(t, err)

	requireDefaultKeySeals(t, cloudSealService(t, provider), keys.created)
	assert.Equal(t, []string{"aes256-gcm96"}, keys.types)
}
