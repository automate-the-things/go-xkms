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

package server

import (
	"context"
	"sync"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// recordingKeyWrapCipher stands in for the key service: it records the key
// each wrap names and "encrypts" by reversing the bytes.
type recordingKeyWrapCipher struct {
	mu     sync.Mutex
	keyIDs []string
	opened []string
}

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func (c *recordingKeyWrapCipher) Encrypt(_ context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	c.mu.Lock()
	c.keyIDs = append(c.keyIDs, req.KeyID)
	c.mu.Unlock()
	return &transport.EncryptResponse{Ciphertext: reversed(req.Plaintext), KeyVersion: 1}, nil
}

func (c *recordingKeyWrapCipher) Decrypt(_ context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	c.mu.Lock()
	c.opened = append(c.opened, req.KeyID)
	c.mu.Unlock()
	return &transport.DecryptResponse{Plaintext: reversed(req.Ciphertext), KeyVersion: 1}, nil
}

func (c *recordingKeyWrapCipher) wrappedUnder() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.keyIDs...)
}

// TestKeyWrap_NodeBackupWrapsUnderTheXKMSKEK proves the embedded qrdb node
// resolves the KEK go-xkms registers: a backup that names the xkms provider
// wraps its DEK through the bound key service, under the named key.
func TestKeyWrap_NodeBackupWrapsUnderTheXKMSKEK(t *testing.T) {
	s := newQRDBTestServer(t)
	t.Cleanup(func() { _ = s.closeQRDBStorage() })
	require.NotNil(t, s.keyWrap)
	assert.Equal(t, xkms.KeyWrapProviderID, s.keyWrap.ProviderID())

	kek := &recordingKeyWrapCipher{}
	s.bindKeyWrap(kek)

	_, err := s.qrdbClient.Backup().CreateBackup(context.Background(), &qrdbtransport.BackupRequest{
		Destination:   t.TempDir(),
		Encryption:    qrdbtransport.EncryptionAES256,
		KeyProviderID: xkms.KeyWrapProviderID,
		KeyRef:        "backup-kek",
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"backup-kek"}, kek.wrappedUnder())
}

// TestKeyWrap_WithoutNodeBindsNothing leaves a server with no embedded node
// without a KEK provider.
func TestKeyWrap_WithoutNodeBindsNothing(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	s.bindKeyWrap(&recordingKeyWrapCipher{})
	assert.Nil(t, s.keyWrap)
}
