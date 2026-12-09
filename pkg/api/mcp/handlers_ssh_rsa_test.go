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

package mcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// TestSSHKeys_SignRSAWithSHA2 runs the production ssh.keys.sign handler with
// an RSA key for each SHA-2 SSH algorithm and checks that the signature has
// the requested format and verifies under the key.
func TestSSHKeys_SignRSAWithSHA2(t *testing.T) {
	server := newSSHServer(t)
	ctx := context.Background()

	result, err := server.handleSSHKeysGenerate(ctx, sshRequest(t, "ssh.keys.generate",
		sdkssh.GenerateRequest{Scope: "user", Owner: "alice", Name: "rsa-key", Algorithm: "rsa"}))
	require.NoError(t, err)
	key, ok := result.(*sdkssh.Key)
	require.True(t, ok, "generate must return *sdkssh.Key, got %T", result)
	pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(key.PublicKey))
	require.NoError(t, err)
	require.Equal(t, gossh.KeyAlgoRSA, pub.Type())

	data := []byte("ssh session data")
	for _, algorithm := range []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512} {
		t.Run(algorithm, func(t *testing.T) {
			result, err := server.handleSSHKeysSign(ctx, sshRequest(t, "ssh.keys.sign",
				SSHSignParams{Scope: "user", Owner: "alice", Name: "rsa-key", Digest: data, Algorithm: algorithm}))
			require.NoError(t, err)
			sig := result.(SSHSignResult)
			assert.Equal(t, algorithm, sig.Format)
			require.NoError(t, pub.Verify(data, &gossh.Signature{Format: sig.Format, Blob: sig.Blob, Rest: sig.Rest}))
		})
	}
}
