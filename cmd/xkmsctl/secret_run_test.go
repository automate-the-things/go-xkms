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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsecure "github.com/jeremyhahn/go-qrdb/sdk/go/secure"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

const secretTestValue = "correct horse\x00battery\n"

// fakeSecrets is a secrets service that records what it was asked.
type fakeSecrets struct {
	secretsClient // panics on a verb the test did not expect

	err      error // answers every verb but describe
	value    string
	record   *client.SecretsDescribeResponse
	denied   error // answers describe
	names    []string
	dials    int // connections opened
	calls    []string
	stored   string
	sent     []byte // the slice the command handed over
	version  uint64
	destroy  *client.SecretsDestroyVersionsRequest
	metadata map[string]string
	rotate   *client.SecretsRotateRequest
	policy   *client.SecretsSetRotationPolicyRequest
	closed   bool
}

func (f *fakeSecrets) call(verb string) error {
	f.calls = append(f.calls, verb)
	return f.err
}

func (f *fakeSecrets) Close() error { f.closed = true; return nil }

func (f *fakeSecrets) CredentialStore(_ context.Context, _ string, value []byte) error {
	f.stored, f.sent = string(value), value
	return f.call("store")
}

func (f *fakeSecrets) buffer(verb string) (*client.SecretsBuffer, error) {
	if err := f.call(verb); err != nil {
		return nil, err
	}
	return qrdbsecure.NewBufferFromBytes([]byte(f.value))
}

func (f *fakeSecrets) CredentialRetrieveBuffer(context.Context, string) (*client.SecretsBuffer, error) {
	return f.buffer("retrieve")
}

func (f *fakeSecrets) CredentialRetrieveVersionBuffer(_ context.Context, req *client.SecretsRetrieveVersionRequest) (*client.SecretsBuffer, error) {
	f.version = req.Version
	return f.buffer("retrieve-version")
}

func (f *fakeSecrets) CredentialList(context.Context, *client.SecretsListRequest) (*client.SecretsListResponse, error) {
	return &client.SecretsListResponse{Names: f.names}, f.call("list")
}

func (f *fakeSecrets) CredentialListVersions(_ context.Context, req *client.SecretsListVersionsRequest) (*client.SecretsListVersionsResponse, error) {
	resp := &client.SecretsListVersionsResponse{Name: req.Name}
	if err := json.Unmarshal([]byte(`[{"version":1,"created_at_unix":60,"grace_until_unix":120},{"version":2,"is_current":true,"created_at_unix":60}]`), &resp.Versions); err != nil {
		return nil, err
	}
	return resp, f.call("versions")
}

func (f *fakeSecrets) CredentialDescribe(context.Context, *client.SecretsDescribeRequest) (*client.SecretsDescribeResponse, error) {
	f.calls = append(f.calls, "describe")
	if f.denied != nil {
		return nil, f.denied
	}
	if f.record == nil {
		return nil, &client.SecretsKeyNotFoundError{Key: "db"}
	}
	return f.record, nil
}

func (f *fakeSecrets) CredentialSetMetadata(_ context.Context, req *client.SecretsSetMetadataRequest) error {
	f.metadata = req.Metadata
	return f.call("metadata")
}

func (f *fakeSecrets) CredentialSoftDelete(context.Context, *client.SecretsSoftDeleteRequest) error {
	return f.call("soft-delete")
}

func (f *fakeSecrets) CredentialUndelete(context.Context, *client.SecretsUndeleteRequest) error {
	return f.call("undelete")
}

func (f *fakeSecrets) CredentialDestroyVersions(_ context.Context, req *client.SecretsDestroyVersionsRequest) error {
	f.destroy = req
	return f.call("destroy")
}

func (f *fakeSecrets) CredentialDelete(context.Context, string) error { return f.call("delete") }

func (f *fakeSecrets) CredentialRotate(_ context.Context, req *client.SecretsRotateRequest) (*client.SecretsRotateResponse, error) {
	f.rotate, f.stored, f.sent = req, string(req.NewValue), req.NewValue
	return &client.SecretsRotateResponse{Name: req.Name, PreviousVersion: 1, NewVersion: 2, GraceUntilUnix: 60}, f.call("rotate")
}

func (f *fakeSecrets) CredentialSetRotationPolicy(_ context.Context, req *client.SecretsSetRotationPolicyRequest) error {
	f.policy = req
	return f.call("set-policy")
}

func (f *fakeSecrets) CredentialRotationPolicy(_ context.Context, name string) (*client.SecretsRotationPolicyResponse, error) {
	return &client.SecretsRotationPolicyResponse{Name: name, Enabled: true, Interval: "720h0m0s", RetainVersions: 3, NextRotation: "2030-01-01T00:00:00Z"}, f.call("get-policy")
}

// secretRun is one run of a secret command.
type secretRun struct {
	stdin    string
	terminal bool
	prompt   string // what the no-echo prompt returns
	format   OutputFormat
}

// secretResult is what a run left behind. exit is -1 when it succeeded.
type secretResult struct {
	stdout, stderr string
	exit           int
}

// run parses args as the shell would and runs the command against f.
func (r secretRun) run(t *testing.T, f *fakeSecrets, args ...string) secretResult {
	t.Helper()
	if r.format == "" {
		r.format = OutputFormatText
	}
	withGlobalConfig(t, &Config{OutputFormat: string(r.format), Protocol: "unix"})
	oldOpen, oldStdin, oldTerminal, oldPassword := openSecretsFn, secretStdin, isTerminalFn, readPasswordFn
	defer func() {
		openSecretsFn, secretStdin, isTerminalFn, readPasswordFn = oldOpen, oldStdin, oldTerminal, oldPassword
	}()
	openSecretsFn = func(context.Context, *client.BackendConfig) (secretsClient, error) {
		f.dials++
		return f, nil
	}
	secretStdin = strings.NewReader(r.stdin)
	isTerminalFn = func(int) bool { return r.terminal }
	readPasswordFn = func(int) ([]byte, error) { return []byte(r.prompt), nil }

	cmd, rest, err := secretCmd.Find(args)
	require.NoError(t, err)
	resetSecretFlags(t, cmd)
	defer resetSecretFlags(t, cmd)
	require.NoError(t, cmd.ParseFlags(rest))
	names := cmd.Flags().Args()
	require.NoError(t, cmd.ValidateArgs(names))

	var res secretResult
	res.stdout = captureStdout(t, func() {
		res.stderr = captureStderr(t, func() {
			res.exit = captureExit(t, func() { cmd.Run(cmd, names) })
		})
	})
	return res
}

// resetSecretFlags resets cmd's flags, the lists among them, which add to
// their value once they were set.
func resetSecretFlags(t *testing.T, cmd *cobra.Command) {
	t.Helper()
	cmd.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		if list, ok := f.Value.(pflag.SliceValue); ok {
			require.NoError(t, list.Replace(nil))
		} else {
			require.NoError(t, f.Value.Set(f.DefValue))
		}
		f.Changed = false
	})
}

func TestSecretPut_ValueFromStdinFileOrPrompt(t *testing.T) {
	file := filepath.Join(t.TempDir(), "value")
	require.NoError(t, os.WriteFile(file, []byte(secretTestValue), 0o600))
	tests := []struct {
		name string
		run  secretRun
		args []string
		want string
	}{
		{name: "piped", run: secretRun{stdin: secretTestValue}, want: secretTestValue},
		{name: "dash", run: secretRun{stdin: secretTestValue, terminal: true}, args: []string{"--file", "-"}, want: secretTestValue},
		{name: "file", run: secretRun{stdin: "not this", terminal: true}, args: []string{"--file", file}, want: secretTestValue},
		{name: "prompt", run: secretRun{stdin: "not this", terminal: true, prompt: " typed "}, want: " typed "},
	}
	for _, tt := range tests {
		for _, verb := range []string{"put", "rotate"} {
			t.Run(verb+" "+tt.name, func(t *testing.T) {
				f := &fakeSecrets{}
				res := tt.run.run(t, f, append([]string{verb, "db"}, tt.args...)...)
				assert.Equal(t, -1, res.exit, res.stderr)
				assert.Equal(t, tt.want, f.stored)
				assert.Equal(t, make([]byte, len(tt.want)), f.sent, "the value is wiped after use")
				assert.NotContains(t, res.stdout+res.stderr, strings.TrimSpace(tt.want))
				assert.True(t, f.closed)
			})
		}
	}
}

func TestSecretPut_WipesValueWhenRefused(t *testing.T) {
	f := &fakeSecrets{err: client.ErrSecretsAuthorizationDenied}
	res := secretRun{stdin: secretTestValue}.run(t, f, "put", "db")
	assert.Equal(t, 1, res.exit)
	assert.Contains(t, res.stderr, "credentials:store")
	assert.NotContains(t, res.stderr, "correct horse")
	assert.Equal(t, make([]byte, len(secretTestValue)), f.sent)
}

func TestSecretPut_ValueUnusable(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "empty", want: ErrSecretValueEmpty.Error()},
		{name: "no such file", args: []string{"--file", filepath.Join(t.TempDir(), "none")}, want: ErrReadSecretFileFailed.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeSecrets{}
			res := secretRun{}.run(t, f, append([]string{"put", "db"}, tt.args...)...)
			assert.Equal(t, 1, res.exit)
			assert.Contains(t, res.stderr, tt.want)
			assert.Empty(t, f.calls)
		})
	}
}

// An empty path is what an unset shell variable leaves. It is not the same as
// no flag, which would print the value or read it from somewhere else.
func TestSecret_EmptyPathRefusedBeforeDial(t *testing.T) {
	for _, args := range [][]string{
		{"get", "db", "--out-file", ""},
		{"get", "db", "--version", "1", "--out-file="},
		{"put", "db", "--file", ""},
		{"rotate", "db", "--file="},
	} {
		for _, terminal := range []bool{false, true} {
			t.Run(strings.Join(args, " "), func(t *testing.T) {
				f := &fakeSecrets{value: secretTestValue}
				res := secretRun{stdin: secretTestValue, terminal: terminal, prompt: secretTestValue}.run(t, f, args...)
				assert.Equal(t, 1, res.exit)
				assert.Contains(t, res.stderr, errSecretPathEmpty.Error())
				assert.Contains(t, res.stderr, "file")
				assert.NotContains(t, res.stdout+res.stderr, "correct horse")
				assert.Zero(t, f.dials, "no connection is opened")
				assert.Empty(t, f.calls)
			})
		}
	}
}

func TestSecretGet_Stdout(t *testing.T) {
	res := secretRun{}.run(t, &fakeSecrets{value: secretTestValue}, "get", "db")
	assert.Equal(t, -1, res.exit, res.stderr)
	assert.Equal(t, secretTestValue, res.stdout, "byte for byte")

	res = secretRun{format: OutputFormatJSON}.run(t, &fakeSecrets{value: secretTestValue}, "get", "db")
	var got struct {
		Name  string `json:"name"`
		Value []byte `json:"value"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.stdout), &got))
	assert.Equal(t, "db", got.Name)
	assert.Equal(t, secretTestValue, string(got.Value))
}

func TestSecretGet_OutputFileMode0600(t *testing.T) {
	out := filepath.Join(t.TempDir(), "value")
	for _, format := range []OutputFormat{OutputFormatText, OutputFormatJSON} {
		res := secretRun{format: format}.run(t, &fakeSecrets{value: secretTestValue}, "get", "db", "--out-file", out)
		assert.Equal(t, -1, res.exit, res.stderr)
		assert.NotContains(t, res.stdout+res.stderr, "correct horse")
		requireSecretFile(t, out)
	}
}

func TestSecretGet_OutputFileReplacesWiderMode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "value")
	require.NoError(t, os.WriteFile(out, []byte("old"), 0o600))
	require.NoError(t, os.Chmod(out, 0o666)) // whatever the umask is
	old, err := os.Open(out)
	require.NoError(t, err)
	defer func() { require.NoError(t, old.Close()) }()

	res := secretRun{}.run(t, &fakeSecrets{value: secretTestValue}, "get", "db", "--out-file", out)
	assert.Equal(t, -1, res.exit, res.stderr)
	requireSecretFile(t, out)

	// Someone who had the wide file open must not see the secret through it.
	seen, err := io.ReadAll(old)
	require.NoError(t, err)
	assert.Equal(t, "old", string(seen))
}

func requireSecretFile(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, secretTestValue, string(got))
}

func TestSecretGet_Version(t *testing.T) {
	f := &fakeSecrets{value: secretTestValue}
	res := secretRun{format: OutputFormatJSON}.run(t, f, "get", "db", "--version", "3")
	assert.Equal(t, -1, res.exit, res.stderr)
	assert.Equal(t, []string{"retrieve-version"}, f.calls)
	assert.Equal(t, uint64(3), f.version)
	assert.Contains(t, res.stdout, `"version": 3`)

	f = &fakeSecrets{}
	res = secretRun{}.run(t, f, "get", "db", "--version", "0")
	assert.Equal(t, 1, res.exit)
	assert.Contains(t, res.stderr, ErrSecretInvalidVersion.Error())
	assert.Empty(t, f.calls)

	f = &fakeSecrets{err: client.ErrSecretsAuthorizationDenied}
	res = secretRun{}.run(t, f, "get", "db", "--version", "3")
	assert.Contains(t, res.stderr, "credentials:retrieve_version")
}

// The answer names a deleted secret; the record names a destroyed version.
func TestSecretGet_SaysWhyItIsGone(t *testing.T) {
	deleted := time.Unix(60, 0)
	precondition := func(code int) error {
		return &qrdbtransport.RequestError{Method: "m", Err: &qrdbtransport.RequestError{Method: "m", StatusCode: code, Err: errors.New(client.ErrSecretsDeleted.Error())}}
	}
	tests := []struct {
		name   string
		err    error
		record *client.SecretsDescribeResponse
		args   []string
		want   error
	}{
		{name: "missing", want: ErrSecretNotFound},
		{name: "deleted", record: &client.SecretsDescribeResponse{DeletedAt: &deleted}, want: ErrSecretDeleted},
		{name: "deleted over rest", err: precondition(409), record: &client.SecretsDescribeResponse{DeletedAt: &deleted}, want: ErrSecretDeleted},
		{name: "deleted over grpc", err: precondition(9), record: &client.SecretsDescribeResponse{DeletedAt: &deleted}, want: ErrSecretDeleted},
		{name: "deleted over mcp", err: precondition(-32009), record: &client.SecretsDescribeResponse{DeletedAt: &deleted}, want: ErrSecretDeleted},
		{name: "destroyed current", record: &client.SecretsDescribeResponse{CurrentVersion: 2, Destroyed: []uint64{1, 2}}, want: ErrSecretVersionDestroyed},
		{name: "destroyed version", record: &client.SecretsDescribeResponse{CurrentVersion: 2, Destroyed: []uint64{1}}, args: []string{"--version", "1"}, want: ErrSecretVersionDestroyed},
		{name: "no such version", record: &client.SecretsDescribeResponse{CurrentVersion: 2}, args: []string{"--version", "9"}, want: ErrSecretNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil {
				tt.err = &client.SecretsKeyNotFoundError{Key: "db"}
			}
			f := &fakeSecrets{err: tt.err, record: tt.record}
			res := secretRun{}.run(t, f, append([]string{"get", "db"}, tt.args...)...)
			assert.Equal(t, 1, res.exit)
			assert.Contains(t, res.stderr, tt.want.Error())
			assert.Empty(t, res.stdout)
		})
	}
}

// A caller who may read but not describe gets the same hint, and no second call
// is made for it.
func TestSecret_DeletedWithoutDescribePermission(t *testing.T) {
	answer := func(code int, text string) error {
		return &qrdbtransport.RequestError{Method: "m", StatusCode: code, Err: errors.New(text)}
	}
	text := client.ErrSecretsDeleted.Error()
	answers := []struct {
		name    string
		err     error
		denied  error
		deleted bool
	}{
		{name: "in process", err: client.ErrSecretsDeleted, denied: client.ErrSecretsAuthorizationDenied, deleted: true},
		{name: "rest", err: answer(409, text), denied: answer(403, "denied"), deleted: true},
		{name: "grpc", err: answer(9, text), denied: answer(7, "denied"), deleted: true},
		{name: "mcp", err: &qrdbtransport.RequestError{Method: "m", Err: answer(-32009, text)}, denied: answer(-32003, "denied"), deleted: true},
		{name: "another conflict", err: answer(409, "another reason"), denied: answer(403, "denied")},
		{name: "missing", err: &client.SecretsKeyNotFoundError{Key: "db"}, denied: answer(403, "denied")},
	}
	commands := []struct {
		call string
		args []string
	}{
		{call: "retrieve", args: []string{"get", "db"}},
		{call: "retrieve-version", args: []string{"get", "db", "--version", "1"}},
		{call: "rotate", args: []string{"rotate", "db"}},
	}
	for _, tt := range answers {
		for _, command := range commands {
			t.Run(tt.name+" "+command.call, func(t *testing.T) {
				f := &fakeSecrets{err: tt.err, denied: tt.denied}
				res := secretRun{stdin: "v"}.run(t, f, command.args...)
				assert.Equal(t, 1, res.exit)
				assert.Empty(t, res.stdout)
				assert.NotContains(t, res.stderr, "permission denied")
				if !tt.deleted {
					assert.NotContains(t, res.stderr, "deleted")
					return
				}
				assert.Contains(t, res.stderr, ErrSecretDeleted.Error())
				assert.Equal(t, []string{command.call}, f.calls)
			})
		}
	}
}

func TestSecretDestroy_AsksFirst(t *testing.T) {
	testSecretAsksFirst(t, "destroy", "destroy")
}

func TestSecretPurge_AsksFirst(t *testing.T) {
	testSecretAsksFirst(t, "purge", "delete")
}

// testSecretAsksFirst checks that verb reaches the service as call only when
// the operator said yes.
func testSecretAsksFirst(t *testing.T, verb, call string) {
	t.Helper()
	tests := []struct {
		name   string
		answer string
		want   []string
	}{
		{name: "yes", answer: "y\n", want: []string{call}},
		{name: "upper case yes", answer: "Y\n", want: []string{call}},
		{name: "yes without a newline", answer: "y", want: []string{call}},
		{name: "no", answer: "n\n"},
		{name: "enter", answer: "\n"},
		{name: "yes on a later line", answer: "\ny\n"},
		{name: "end of input"},
	}
	for _, tt := range tests {
		for _, terminal := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, terminal %t", tt.name, terminal), func(t *testing.T) {
				f := &fakeSecrets{}
				res := secretRun{stdin: tt.answer, terminal: terminal}.run(t, f, verb, "db")
				assert.Equal(t, -1, res.exit, res.stderr)
				assert.Equal(t, tt.want, f.calls)
				assert.Equal(t, len(tt.want), f.dials, "connections")
				assert.Contains(t, res.stderr, "secret 'db'", "the question")
				assert.Equal(t, tt.want == nil, strings.Contains(res.stderr, "Aborted"))
			})
		}
	}
}

func TestSecretDestroyAndPurge_NoFlagSkipsTheQuestion(t *testing.T) {
	for _, cmd := range []*cobra.Command{secretDestroyCmd, secretPurgeCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			assert.Nil(t, cmd.Flags().Lookup("force"))
			assert.Nil(t, cmd.Flags().ShorthandLookup("f"))
			assert.NotContains(t, cmd.Long, "--force")
		})
	}
}

func TestSecretDestroy_Versions(t *testing.T) {
	f := &fakeSecrets{}
	res := secretRun{terminal: true, stdin: "y\n"}.run(t, f, "destroy", "db", "--versions", "1,2")
	assert.Equal(t, -1, res.exit, res.stderr)
	assert.Equal(t, []uint64{1, 2}, f.destroy.Versions)
	assert.Contains(t, res.stderr, "version 1, 2 of secret 'db'")

	f = &fakeSecrets{}
	res = secretRun{stdin: "y\n"}.run(t, f, "destroy", "db")
	assert.Equal(t, -1, res.exit, res.stderr)
	assert.Empty(t, f.destroy.Versions, "none named is every version")

	f = &fakeSecrets{}
	res = secretRun{stdin: "y\n"}.run(t, f, "destroy", "db", "--versions", "0")
	assert.Equal(t, 1, res.exit)
	assert.Empty(t, f.calls)
}

func TestSecretList_JSON(t *testing.T) {
	tests := []struct {
		name  string
		names []string
		want  string
	}{
		{name: "some", names: []string{"a", "b"}, want: `{"names":["a","b"],"total":2}`},
		{name: "none", want: `{"names":[],"total":0}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := secretRun{format: OutputFormatJSON}.run(t, &fakeSecrets{names: tt.names}, "list")
			assert.Equal(t, -1, res.exit, res.stderr)
			assert.JSONEq(t, tt.want, res.stdout)
		})
	}
}

func TestSecretRecords_TextAndJSON(t *testing.T) {
	deleted := time.Unix(60, 0)
	record := &client.SecretsDescribeResponse{Name: "db", CurrentVersion: 2, DeletedAt: &deleted, Destroyed: []uint64{1}, Metadata: map[string]string{"b": "2", "a": "1"}}
	tests := []struct {
		args []string
		text []string
		json []string
	}{
		{args: []string{"list"}, text: []string{"No secrets found"}, json: []string{"names"}},
		{args: []string{"versions", "db"}, text: []string{"previous", "current", "1970-01-01T00:02:00Z"}, json: []string{"name", "versions"}},
		{args: []string{"describe", "db"}, text: []string{"Deleted:         1970-01-01T00:01:00Z", "Destroyed:       1", "  a=1\n  b=2"}, json: []string{"name", "current_version", "metadata"}},
		{args: []string{"rotate", "db"}, text: []string{"from version 1 to 2", "until 1970-01-01T00:01:00Z"}, json: []string{"name", "new_version"}},
		{args: []string{"rotation-policy", "get", "db"}, text: []string{"720h0m0s", "Retain versions: 3", "2030-01-01"}, json: []string{"name", "enabled", "interval"}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			res := secretRun{stdin: secretTestValue}.run(t, &fakeSecrets{record: record}, tt.args...)
			assert.Equal(t, -1, res.exit, res.stderr)
			for _, want := range tt.text {
				assert.Contains(t, res.stdout, want)
			}
			res = secretRun{stdin: secretTestValue, format: OutputFormatJSON}.run(t, &fakeSecrets{record: record}, tt.args...)
			var got map[string]any
			require.NoError(t, json.Unmarshal([]byte(res.stdout), &got), res.stdout)
			for _, want := range tt.json {
				assert.Contains(t, got, want)
			}
			assert.NotContains(t, res.stdout, "correct horse")
		})
	}
}

func TestSecretDeleteAndUndelete(t *testing.T) {
	for verb, call := range map[string]string{"delete": "soft-delete", "undelete": "undelete"} {
		f := &fakeSecrets{}
		res := secretRun{}.run(t, f, verb, "db")
		assert.Equal(t, -1, res.exit, res.stderr)
		assert.Equal(t, []string{call}, f.calls)
	}
}

func TestSecretMetadata(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want map[string]string
		err  error
	}{
		{name: "set", args: []string{"--set", "owner=db team", "--set", "url=a=b,c"}, want: map[string]string{"owner": "db team", "url": "a=b,c"}},
		{name: "clear", args: []string{"--clear"}, want: map[string]string{}},
		{name: "neither", err: ErrSecretMetadataFlags},
		{name: "both", args: []string{"--clear", "--set", "a=b"}, err: ErrSecretMetadataFlags},
		{name: "not a pair", args: []string{"--set", "a"}, err: ErrSecretMetadataPair},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeSecrets{}
			res := secretRun{}.run(t, f, append([]string{"metadata", "db"}, tt.args...)...)
			assert.Equal(t, tt.want, f.metadata)
			if tt.err != nil {
				assert.Equal(t, 1, res.exit)
				assert.Contains(t, res.stderr, tt.err.Error())
			}
		})
	}
}

func TestSecretRotate_GracePeriod(t *testing.T) {
	f := &fakeSecrets{}
	res := secretRun{stdin: "v"}.run(t, f, "rotate", "db", "--grace-period", "24h")
	assert.Equal(t, -1, res.exit, res.stderr)
	assert.Equal(t, int64(86400), f.rotate.GracePeriodSeconds)

	for _, grace := range []string{"-1s", "1500ms"} {
		f = &fakeSecrets{}
		res = secretRun{stdin: "v"}.run(t, f, "rotate", "db", "--grace-period", grace)
		assert.Equal(t, 1, res.exit)
		assert.Contains(t, res.stderr, ErrSecretInvalidGrace.Error())
		assert.Empty(t, f.calls)
	}
}

func TestSecretRotate_DeletedSecret(t *testing.T) {
	deleted := time.Unix(60, 0)
	f := &fakeSecrets{
		err:    &qrdbtransport.RequestError{Method: "m", StatusCode: 409, Err: errors.New(client.ErrSecretsDeleted.Error())},
		record: &client.SecretsDescribeResponse{DeletedAt: &deleted},
	}
	res := secretRun{stdin: "v"}.run(t, f, "rotate", "db")
	assert.Equal(t, 1, res.exit)
	assert.Contains(t, res.stderr, ErrSecretDeleted.Error())
}

func TestSecretRotationPolicySet(t *testing.T) {
	f := &fakeSecrets{}
	res := secretRun{}.run(t, f, "rotation-policy", "set", "db", "--interval", "720h", "--retain-versions", "3")
	assert.Equal(t, -1, res.exit, res.stderr)
	assert.Equal(t, &client.SecretsSetRotationPolicyRequest{Name: "db", Enabled: true, Interval: "720h0m0s", RetainVersions: 3}, f.policy)

	f = &fakeSecrets{}
	res = secretRun{}.run(t, f, "rotation-policy", "set", "db", "--disable")
	assert.Equal(t, -1, res.exit, res.stderr)
	assert.Equal(t, &client.SecretsSetRotationPolicyRequest{Name: "db"}, f.policy)
}

func TestSecretRotationPolicySet_InvalidInterval(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want error
	}{
		{name: "no unit", args: []string{"--interval", "30"}, want: ErrSecretInvalidInterval},
		{name: "days", args: []string{"--interval", "30d"}, want: ErrSecretInvalidInterval},
		{name: "zero", args: []string{"--interval", "0s"}, want: ErrSecretInvalidInterval},
		{name: "negative", args: []string{"--interval=-1h"}, want: ErrSecretInvalidInterval},
		{name: "none", want: ErrSecretPolicyFlags},
		{name: "with disable", args: []string{"--interval", "1h", "--disable"}, want: ErrSecretPolicyFlags},
		{name: "no versions", args: []string{"--interval", "1h", "--retain-versions", "0"}, want: ErrSecretInvalidRetain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeSecrets{}
			res := secretRun{}.run(t, f, append([]string{"rotation-policy", "set", "db"}, tt.args...)...)
			assert.Equal(t, 1, res.exit)
			assert.Contains(t, res.stderr, tt.want.Error())
			assert.Empty(t, f.calls)
		})
	}
}

func TestSecret_UnknownOutputFormatChangesNothing(t *testing.T) {
	f := &fakeSecrets{value: secretTestValue}
	for _, args := range [][]string{{"get", "db"}, {"purge", "db"}} {
		res := secretRun{format: "yaml", stdin: "y\n"}.run(t, f, args...)
		assert.Equal(t, 1, res.exit)
		assert.NotContains(t, res.stdout, "correct horse")
	}
	assert.Empty(t, f.calls)
}

func TestSecret_ConnectionRefused(t *testing.T) {
	withGlobalConfig(t, &Config{OutputFormat: string(OutputFormatText), Protocol: "quic"})
	stderr := captureStderr(t, func() {
		assert.Equal(t, 1, captureExit(t, func() { secretListCmd.Run(secretListCmd, nil) }))
	})
	assert.Contains(t, stderr, ErrSecretTransport.Error())

	withGlobalConfig(t, &Config{OutputFormat: string(OutputFormatText), Server: "https://localhost:1", JWTToken: "t"})
	stderr = captureStderr(t, func() {
		assert.Equal(t, 1, captureExit(t, func() { secretListCmd.Run(secretListCmd, nil) }))
	})
	assert.Contains(t, stderr, ErrSecretToken.Error())
}

func TestPromptSecretBytes_ReadFails(t *testing.T) {
	old := readPasswordFn
	defer func() { readPasswordFn = old }()
	typed := []byte("typed")
	readPasswordFn = func(int) ([]byte, error) { return typed, errors.New("boom") }
	_, err := promptSecretBytes()
	require.ErrorIs(t, err, ErrReadSecretFailed)
	assert.True(t, bytes.Equal(make([]byte, 5), typed))
}
