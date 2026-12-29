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

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

func TestSecretBackendConfig(t *testing.T) {
	tests := []struct {
		name         string
		cfg          Config
		wantProtocol client.Protocol
		wantAddress  string
		wantErr      error
	}{
		{name: "nothing set is the socket", wantProtocol: client.ProtocolUnix},
		{name: "unix", cfg: Config{Protocol: "unix", Server: "unix:///run/x.sock"}, wantProtocol: client.ProtocolUnix, wantAddress: "/run/x.sock"},
		{name: "server alone is rest", cfg: Config{Server: "localhost:1"}, wantProtocol: client.ProtocolREST, wantAddress: "localhost:1"},
		{name: "scheme wins", cfg: Config{Protocol: "rest", Server: "grpcs://localhost:1"}, wantProtocol: client.ProtocolGRPC, wantAddress: "grpcs://localhost:1"},
		{name: "https", cfg: Config{Server: "https://localhost:1"}, wantProtocol: client.ProtocolREST, wantAddress: "https://localhost:1"},
		{name: "mcp", cfg: Config{Protocol: "mcp", Server: "localhost:1"}, wantProtocol: client.ProtocolMCP, wantAddress: "localhost:1"},
		{name: "quic is for the sdk to refuse", cfg: Config{Protocol: "quic"}, wantProtocol: client.ProtocolQUIC},
		{name: "embedded", cfg: Config{Protocol: "embedded"}, wantErr: ErrSecretTransport},
		{name: "unknown", cfg: Config{Protocol: "carrier-pigeon"}, wantErr: ErrSecretTransport},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := secretBackendConfig(&tt.cfg)
			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				return
			}
			assert.Equal(t, tt.wantProtocol, got.Protocol)
			assert.Equal(t, tt.wantAddress, got.Address)
		})
	}
}

func TestSecretBackendConfig_CarriesTLSAndToken(t *testing.T) {
	got, err := secretBackendConfig(&Config{Protocol: "grpc", TLSCert: "c", TLSKey: "k", TLSCACert: "a", SPKIPin: "p", JWTToken: "t"})
	require.NoError(t, err)
	assert.Equal(t, []string{"c", "k", "a", "p", "t"},
		[]string{got.TLSCertFile, got.TLSKeyFile, got.TLSCAFile, got.SPKIPin, got.JWTToken})
}

func TestReadSecretBytes_GrowsAndKeepsEveryByte(t *testing.T) {
	want := bytes.Repeat([]byte{0, 1, 2, '\n'}, 5000)
	got, err := readSecretBytes(bytes.NewReader(want))
	require.NoError(t, err)
	assert.True(t, bytes.Equal(want, got))
}

// keepingReader keeps the buffers it was given, to look at them later.
type keepingReader struct {
	src     io.Reader
	buffers [][]byte
}

func (r *keepingReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	r.buffers = append(r.buffers, p[:n])
	return n, err
}

func TestReadSecretBytes_WipesBuffersItOutgrows(t *testing.T) {
	r := &keepingReader{src: bytes.NewReader(bytes.Repeat([]byte{7}, secretReadChunk+1))}
	got, err := readSecretBytes(r)
	require.NoError(t, err)
	assert.Len(t, got, secretReadChunk+1)
	assert.Equal(t, make([]byte, secretReadChunk), r.buffers[0])
}

func TestReadSecretBytes_WipesOnError(t *testing.T) {
	r := &keepingReader{src: io.MultiReader(bytes.NewReader([]byte("part")), &failingReader{})}
	_, err := readSecretBytes(r)
	require.Error(t, err)
	assert.Equal(t, make([]byte, 4), r.buffers[0])
}

func TestSecretError(t *testing.T) {
	const permission = "credentials:store"
	request := func(code int) error {
		return &qrdbtransport.RequestError{Method: "m", StatusCode: code, Err: errors.New("answer")}
	}
	tests := []struct {
		name string
		err  error
		want error
		text string
	}{
		{name: "none"},
		{name: "missing", err: &client.SecretsKeyNotFoundError{Key: "k"}, want: ErrSecretNotFound, text: "secret list"},
		{name: "missing version", err: client.ErrSecretsVersionNotFound, want: ErrSecretNotFound, text: "secret versions"},
		{name: "destroyed", err: client.ErrSecretsVersionDestroyed, want: ErrSecretVersionDestroyed, text: "cannot be recovered"},
		{name: "deleted", err: client.ErrSecretsDeleted, want: ErrSecretDeleted, text: "secret undelete"},
		{name: "transport", err: &client.SecretsTransportUnsupportedError{Protocol: client.ProtocolQUIC}, want: ErrSecretTransport, text: "unix, rest, grpc or mcp"},
		{name: "token", err: fmt.Errorf("x: %w", client.ErrNotSupported), want: ErrSecretToken, text: "--tls-cert"},
		{name: "denied in process", err: client.ErrSecretsAuthorizationDenied, want: client.ErrSecretsAuthorizationDenied, text: permission},
		{name: "denied over rest", err: request(http.StatusForbidden), text: permission},
		{name: "denied over grpc", err: request(int(codes.PermissionDenied)), text: permission},
		{name: "denied over mcp", err: &qrdbtransport.RequestError{Method: "m", Err: request(secretMCPDenied)}, text: permission},
		{name: "other", err: request(http.StatusInternalServerError), text: "answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := secretError(tt.err, permission)
			if tt.err == nil {
				require.NoError(t, got)
				return
			}
			require.ErrorIs(t, got, tt.err)
			if tt.want != nil {
				require.ErrorIs(t, got, tt.want)
			}
			assert.Contains(t, got.Error(), tt.text)
			var denied *SecretPermissionError
			assert.Equal(t, tt.text == permission, errors.As(got, &denied))
		})
	}
}

func TestSecretPut_NoValueFlag(t *testing.T) {
	for _, cmd := range []*cobra.Command{secretPutCmd, secretRotateCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			for _, name := range []string{"value", "secret", "data", "new-value"} {
				assert.Nil(t, cmd.Flags().Lookup(name), "--%s", name)
			}
			require.NoError(t, cmd.Args(cmd, []string{"name"}))
			require.Error(t, cmd.Args(cmd, []string{"name", "value"}), "a value is not an argument")
			assert.Contains(t, cmd.Long, "A newline at the end")
		})
	}
}
