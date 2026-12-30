package main

import (
	"context"
	"errors"
	"testing"
	"time"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errSecretsBoom is the failure fakeSecrets answers with.
var errSecretsBoom = errors.New("secrets boom")

// fakeSecrets stands in for the secrets service and records each request. A
// verb the tests do not expect panics on the nil interfaces.
type fakeSecrets struct {
	client.SecretsClient
	client.SecretsLifecycleClient

	err      error
	closeErr error
	value    string

	calls     []string
	stored    string
	retrieved *client.SecretsRetrieveVersionRequest
	rotated   client.SecretsRotateRequest
	newValue  string
	destroyed *client.SecretsDestroyVersionsRequest
	metadata  *client.SecretsSetMetadataRequest
	policy    *client.SecretsSetRotationPolicyRequest
	buffer    *client.SecretsBuffer
	closed    int
}

func (f *fakeSecrets) call(verb, name string) error {
	f.calls = append(f.calls, verb+" "+name)
	return f.err
}

func (f *fakeSecrets) Close() error {
	f.closed++
	return f.closeErr
}

func (f *fakeSecrets) CredentialStore(_ context.Context, name string, value []byte) error {
	f.stored = string(value)
	return f.call("store", name)
}

func (f *fakeSecrets) CredentialRetrieveVersionBuffer(_ context.Context, req *client.SecretsRetrieveVersionRequest) (*client.SecretsBuffer, error) {
	f.retrieved = req
	if err := f.call("retrieve", req.Name); err != nil {
		return nil, err
	}
	var err error
	f.buffer, err = secure.NewBufferFromBytes([]byte(f.value))
	return f.buffer, err
}

func (f *fakeSecrets) CredentialList(context.Context, *client.SecretsListRequest) (*client.SecretsListResponse, error) {
	return &client.SecretsListResponse{Names: []string{"b/two", "a one"}}, f.call("list", "")
}

func (f *fakeSecrets) CredentialListVersions(_ context.Context, req *client.SecretsListVersionsRequest) (*client.SecretsListVersionsResponse, error) {
	return &client.SecretsListVersionsResponse{Versions: []client.SecretsVersionInfo{
		{Version: 1, GraceUntilUnix: 3600}, {Version: 2, IsCurrent: true, CreatedAtUnix: 60},
	}}, f.call("versions", req.Name)
}

func (f *fakeSecrets) CredentialDescribe(_ context.Context, req *client.SecretsDescribeRequest) (*client.SecretsDescribeResponse, error) {
	deleted := time.Unix(0, 0)
	return &client.SecretsDescribeResponse{
		Name: req.Name, CurrentVersion: 3, DeletedAt: &deleted, Destroyed: []uint64{1, 2},
		Metadata: map[string]string{"owner": "billing", "env": "prod"},
	}, f.call("describe", req.Name)
}

func (f *fakeSecrets) CredentialSetMetadata(_ context.Context, req *client.SecretsSetMetadataRequest) error {
	f.metadata = req
	return f.call("metadata", req.Name)
}

func (f *fakeSecrets) CredentialSoftDelete(_ context.Context, req *client.SecretsSoftDeleteRequest) error {
	return f.call("soft-delete", req.Name)
}

func (f *fakeSecrets) CredentialUndelete(_ context.Context, req *client.SecretsUndeleteRequest) error {
	return f.call("undelete", req.Name)
}

func (f *fakeSecrets) CredentialDestroyVersions(_ context.Context, req *client.SecretsDestroyVersionsRequest) error {
	f.destroyed = req
	return f.call("destroy", req.Name)
}

func (f *fakeSecrets) CredentialDelete(_ context.Context, name string) error {
	return f.call("delete", name)
}

func (f *fakeSecrets) CredentialRotate(_ context.Context, req *client.SecretsRotateRequest) (*client.SecretsRotateResponse, error) {
	f.rotated, f.newValue = *req, string(req.NewValue)
	return &client.SecretsRotateResponse{Name: req.Name, PreviousVersion: 1, NewVersion: 2, GraceUntilUnix: 3600}, f.call("rotate", req.Name)
}

func (f *fakeSecrets) CredentialSetRotationPolicy(_ context.Context, req *client.SecretsSetRotationPolicyRequest) error {
	f.policy = req
	return f.call("set-policy", req.Name)
}

func (f *fakeSecrets) CredentialRotationPolicy(_ context.Context, name string) (*client.SecretsRotationPolicyResponse, error) {
	return &client.SecretsRotationPolicyResponse{
		Name: name, Enabled: true, Interval: "720h0m0s", RetainVersions: 2, NextRotation: "2026-01-31T00:00:00Z",
	}, f.call("policy", name)
}

// withFakeSecrets makes every secret command of the test reach a fake.
func withFakeSecrets(t *testing.T) *fakeSecrets {
	t.Helper()
	fake := &fakeSecrets{value: "s3cret\x00\n"}
	original := openSecretsFn
	t.Cleanup(func() { openSecretsFn = original })
	openSecretsFn = func(context.Context, *client.BackendConfig) (client.SecretsConn, error) { return fake, nil }
	return fake
}

func TestSecretsConfig_ServerScheme(t *testing.T) {
	for _, tc := range []struct {
		server, transport string
		protocol          client.Protocol
		address           string
	}{
		{"", "unix", client.ProtocolUnix, ""},
		{"localhost:9443", "grpc", client.ProtocolGRPC, "localhost:9443"},
		{"/run/xkms.sock", "unix", client.ProtocolUnix, "/run/xkms.sock"},
		{"unix:///run/xkms.sock", "rest", client.ProtocolUnix, "unix:///run/xkms.sock"},
		{"https://localhost:8443", "unix", client.ProtocolREST, "https://localhost:8443"},
		{"grpcs://localhost:9443", "unix", client.ProtocolGRPC, "localhost:9443"},
		{"mcps://localhost:9444", "unix", client.ProtocolMCP, "localhost:9444"},
		{"", "embedded", client.ProtocolEmbedded, ""},
		{"quic://localhost:8444", "unix", client.ProtocolQUIC, "quic://localhost:8444"},
	} {
		t.Run(tc.transport+" "+tc.server, func(t *testing.T) {
			cfg, err := (&Config{
				Protocol: tc.transport, Server: tc.server,
				TLSCert: "cert", TLSKey: "key", TLSCACert: "ca", SPKIPin: "pin", JWTToken: "token",
			}).secretsConfig()
			require.NoError(t, err)
			assert.Equal(t, &client.BackendConfig{
				Protocol: tc.protocol, Address: tc.address,
				TLSCertFile: "cert", TLSKeyFile: "key", TLSCAFile: "ca", SPKIPin: "pin", JWTToken: "token",
			}, cfg)
		})
	}
}

// TestSecretsConfig_Refusals goes through the real OpenSecrets: a scheme
// without TLS and a transport that serves no secrets are refused.
func TestSecretsConfig_Refusals(t *testing.T) {
	open := func(server, transport string) error {
		cfg, err := (&Config{Protocol: transport, Server: server}).secretsConfig()
		require.NoError(t, err)
		_, err = client.OpenSecrets(context.Background(), cfg)
		return err
	}
	for _, server := range []string{"http://localhost:1", "grpc://localhost:1", "mcp://localhost:1"} {
		var plaintext *client.SecretsPlaintextError
		assert.ErrorAs(t, open(server, "unix"), &plaintext, server)
	}
	for _, transport := range []string{"quic", "embedded", "carrier-pigeon"} {
		var unsupported *client.SecretsTransportUnsupportedError
		assert.ErrorAs(t, open("", transport), &unsupported, transport)
	}
	var unsupported *client.SecretsTransportUnsupportedError
	assert.ErrorAs(t, open("quic://localhost:1", "unix"), &unsupported)
}

func TestReadSecretValue_Errors(t *testing.T) {
	withPromptInput(t, "\r\n")
	_, err := readSecretValue("")
	require.ErrorIs(t, err, ErrSecretValueEmpty)

	secretStdin = failingReader{}
	_, err = readSecretValue("")
	require.ErrorIs(t, err, ErrReadSecretFailed)
	require.ErrorIs(t, err, errPromptBoom)

	_, err = readSecretValue(t.TempDir() + "/missing")
	require.ErrorIs(t, err, ErrReadSecretFileFailed)

	withTerminalPrompt(t, "", errPromptBoom)
	_, err = readSecretValue("")
	require.ErrorIs(t, err, errPromptBoom)
}

func TestConfirmSecret(t *testing.T) {
	for answer, ok := range map[string]bool{
		"y\n": true, "YES\n": true, " yes": true,
		"": false, "\n": false, "n\n": false, "yess\n": false, "no\ny\n": false,
	} {
		withPromptInput(t, answer)
		err := confirmSecret(false, "Sure?")
		if ok {
			assert.NoError(t, err, "%q", answer)
		} else {
			assert.ErrorIs(t, err, ErrSecretNotConfirmed, "%q", answer)
		}
	}
	secretStdin = failingReader{}
	err := confirmSecret(false, "Sure?")
	require.ErrorIs(t, err, ErrSecretNotConfirmed)
	require.ErrorIs(t, err, errPromptBoom)
	require.NoError(t, confirmSecret(true, "Sure?"))
}
