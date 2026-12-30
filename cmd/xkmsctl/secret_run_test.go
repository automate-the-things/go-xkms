package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runSecretCmd runs cmd as the root command would, and returns its error and
// what it printed. handleError ends the process, so the error comes from the
// verb itself.
func runSecretCmd(t *testing.T, format string, cmd *cobra.Command, verb func(context.Context, *secretRun) error, args ...string) (string, error) {
	t.Helper()
	withGlobalConfig(t, &Config{OutputFormat: format, Protocol: "unix"})
	resetSecretFlags(t, cmd)
	t.Cleanup(func() { resetSecretFlags(t, cmd) })
	require.NoError(t, cmd.ParseFlags(args))
	require.NoError(t, cmd.ValidateArgs(cmd.Flags().Args()))
	var err error
	out := captureStdout(t, func() {
		r := &secretRun{cfg: getConfig(), printer: NewPrinter(format, os.Stdout), flags: newFlagReader(cmd)}
		if rest := cmd.Flags().Args(); len(rest) > 0 {
			r.name = rest[0]
		}
		err = verb(context.Background(), r)
	})
	return out, err
}

// resetSecretFlags is resetCmdFlags for a command that may have list flags:
// setting one to its default text would add "[]" as an element.
func resetSecretFlags(t *testing.T, cmd *cobra.Command) {
	t.Helper()
	resetCmdFlags(t, cmd)
	for _, name := range []string{"set", "version"} {
		if f := cmd.Flags().Lookup(name); f != nil {
			if list, ok := f.Value.(interface{ Replace([]string) error }); ok {
				require.NoError(t, list.Replace(nil))
			}
		}
	}
}

func TestSecretPut_ValueFromStdinFileOrPrompt(t *testing.T) {
	fake := withFakeSecrets(t)

	withPromptInput(t, "from stdin\nline two\r\n")
	out, err := runSecretCmd(t, "text", secretPutCmd, secretPut, "db/password")
	require.NoError(t, err)
	assert.Equal(t, "from stdin\nline two", fake.stored)
	assert.Contains(t, out, "db/password")
	assert.NotContains(t, out, "line two")

	file := filepath.Join(t.TempDir(), "value")
	require.NoError(t, os.WriteFile(file, []byte("\x00from file\n"), 0o600))
	_, err = runSecretCmd(t, "text", secretPutCmd, secretPut, "db/password", "--file", file)
	require.NoError(t, err)
	assert.Equal(t, "\x00from file\n", fake.stored)

	withTerminalPrompt(t, "from prompt", nil)
	_, err = runSecretCmd(t, "text", secretPutCmd, secretPut, "db/password")
	require.NoError(t, err)
	assert.Equal(t, "from prompt", fake.stored)
	assert.Equal(t, []string{"store db/password", "store db/password", "store db/password"}, fake.calls)
	assert.Equal(t, 3, fake.closed)
}

func TestSecretPut_EmptyValue(t *testing.T) {
	fake := withFakeSecrets(t)
	withPromptInput(t, "")
	_, err := runSecretCmd(t, "text", secretPutCmd, secretPut, "db/password")
	require.ErrorIs(t, err, ErrSecretValueEmpty)
	assert.Empty(t, fake.calls)
}

// TestSecretPut_NoValueFlag: a value on the command line shows in the shell
// history and the process list.
func TestSecretPut_NoValueFlag(t *testing.T) {
	for _, cmd := range []*cobra.Command{secretPutCmd, secretRotateCmd} {
		assert.Nil(t, cmd.Flags().Lookup("value"), cmd.Name())
		assert.Error(t, cmd.ParseFlags([]string{"--value", "x"}), cmd.Name())
		assert.Error(t, cmd.ValidateArgs([]string{"name", "value"}), cmd.Name())
	}
}

func TestSecretGet_OutputFileMode0600(t *testing.T) {
	fake := withFakeSecrets(t)
	file := filepath.Join(t.TempDir(), "value")
	require.NoError(t, os.WriteFile(file, []byte("old"), 0o644))

	out, err := runSecretCmd(t, "text", secretGetCmd, secretGet, "db/password", "--output-file", file)
	require.NoError(t, err)
	assert.NotContains(t, out, "s3cret")
	got, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, fake.value, string(got))
	info, err := os.Stat(file)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.False(t, fake.buffer.IsAlive(), "the value stays in memory")

	_, err = runSecretCmd(t, "text", secretGetCmd, secretGet, "db/password", "--output-file", filepath.Join(t.TempDir(), "no", "dir"))
	require.ErrorIs(t, err, ErrWriteSecretFileFailed)
	assert.False(t, fake.buffer.IsAlive(), "the value stays in memory")
}

func TestSecretGet_Version(t *testing.T) {
	fake := withFakeSecrets(t)

	out, err := runSecretCmd(t, "text", secretGetCmd, secretGet, "db/password", "--version", "3")
	require.NoError(t, err)
	assert.Equal(t, &client.SecretsRetrieveVersionRequest{Name: "db/password", Version: 3}, fake.retrieved)
	assert.Equal(t, fake.value, out, "text output is the raw value and nothing else")

	out, err = runSecretCmd(t, "json", secretGetCmd, secretGet, "db/password")
	require.NoError(t, err)
	assert.Equal(t, uint64(0), fake.retrieved.Version)
	assert.JSONEq(t, `{"name":"db/password","value":"czNjcmV0AAo="}`, out)

	_, err = runSecretCmd(t, "xml", secretGetCmd, secretGet, "db/password")
	require.ErrorIs(t, err, ErrUnknownOutputFormat)
	assert.False(t, fake.buffer.IsAlive(), "the value stays in memory")
}

func TestSecretDestroy_AsksFirst(t *testing.T) {
	fake := withFakeSecrets(t)
	withPromptInput(t, "n\n")
	_, err := runSecretCmd(t, "text", secretDestroyCmd, secretDestroy, "db/password", "--version", "1")
	require.ErrorIs(t, err, ErrSecretNotConfirmed)
	_, err = runSecretCmd(t, "text", secretDestroyCmd, secretDestroy, "db/password", "--all")
	require.ErrorIs(t, err, ErrSecretNotConfirmed)
	require.Empty(t, fake.calls)

	withPromptInput(t, "yes\n")
	_, err = runSecretCmd(t, "text", secretDestroyCmd, secretDestroy, "db/password", "--version", "1", "--version", "2")
	require.NoError(t, err)
	assert.Equal(t, &client.SecretsDestroyVersionsRequest{Name: "db/password", Versions: []uint64{1, 2}}, fake.destroyed)

	_, err = runSecretCmd(t, "text", secretDestroyCmd, secretDestroy, "db/password", "--all", "--yes")
	require.NoError(t, err)
	assert.Empty(t, fake.destroyed.Versions)
}

// TestSecretDestroy_NamesVersions: a request without versions destroys every
// one, so a command that names none, or a wrong one, sends nothing.
func TestSecretDestroy_NamesVersions(t *testing.T) {
	fake := withFakeSecrets(t)
	for _, tc := range []struct {
		args []string
		want error
	}{
		{nil, ErrSecretDestroyFlags},
		{[]string{"--version", ""}, ErrSecretDestroyFlags},
		{[]string{"--version", "1", "--all"}, ErrSecretDestroyFlags},
		{[]string{"--version", "0"}, ErrSecretVersionInvalid},
		{[]string{"--version", "-1"}, ErrSecretVersionInvalid},
		{[]string{"--version", "1,x"}, ErrSecretVersionInvalid},
	} {
		_, err := runSecretCmd(t, "text", secretDestroyCmd, secretDestroy, append([]string{"db/password", "--yes"}, tc.args...)...)
		assert.ErrorIs(t, err, tc.want, "%q", tc.args)
	}
	assert.Empty(t, fake.calls)
}

func TestSecretPurge_AsksFirst(t *testing.T) {
	fake := withFakeSecrets(t)
	withPromptInput(t, "\n")
	_, err := runSecretCmd(t, "text", secretPurgeCmd, secretPurge, "db/password")
	require.ErrorIs(t, err, ErrSecretNotConfirmed)
	require.Empty(t, fake.calls)

	withPromptInput(t, "y\n")
	_, err = runSecretCmd(t, "text", secretPurgeCmd, secretPurge, "db/password")
	require.NoError(t, err)
	_, err = runSecretCmd(t, "text", secretPurgeCmd, secretPurge, "db/password", "--yes")
	require.NoError(t, err)
	assert.Equal(t, []string{"delete db/password", "delete db/password"}, fake.calls)
}

func TestSecretList_JSON(t *testing.T) {
	withFakeSecrets(t)
	out, err := runSecretCmd(t, "json", secretListCmd, secretList)
	require.NoError(t, err)
	assert.JSONEq(t, `{"names":["a one","b/two"]}`, out)

	out, err = runSecretCmd(t, "text", secretListCmd, secretList)
	require.NoError(t, err)
	assert.Equal(t, "a one\nb/two\n", out)
}

func TestSecretMetadata(t *testing.T) {
	fake := withFakeSecrets(t)
	_, err := runSecretCmd(t, "text", secretMetadataCmd, secretMetadata, "db/password", "--set", "owner=a,b=c", "--set", "env=")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"owner": "a,b=c", "env": ""}, fake.metadata.Metadata)

	_, err = runSecretCmd(t, "text", secretMetadataCmd, secretMetadata, "db/password", "--clear")
	require.NoError(t, err)
	assert.Empty(t, fake.metadata.Metadata)

	fake.calls = nil
	for _, tc := range []struct {
		args []string
		want error
	}{
		{nil, ErrSecretMetadataFlags},
		{[]string{"--clear", "--set", "a=b"}, ErrSecretMetadataFlags},
		{[]string{"--set", "owner"}, ErrSecretMetadataPair},
		{[]string{"--set", "=billing"}, ErrSecretMetadataPair},
		{[]string{"--set", "a=b", "--set", "a=c"}, ErrSecretMetadataPair},
	} {
		_, err := runSecretCmd(t, "text", secretMetadataCmd, secretMetadata, append([]string{"db/password"}, tc.args...)...)
		assert.ErrorIs(t, err, tc.want, "%q", tc.args)
	}
	assert.Empty(t, fake.calls)
}

func TestSecretRotate(t *testing.T) {
	fake := withFakeSecrets(t)
	withPromptInput(t, "new\n")
	out, err := runSecretCmd(t, "text", secretRotateCmd, secretRotate, "db/password", "--grace-period", "1h30m")
	require.NoError(t, err)
	assert.Equal(t, "new", fake.newValue)
	assert.Equal(t, int64(5400), fake.rotated.GracePeriodSeconds)
	assert.Equal(t, "Rotated secret db/password: version 1 to 2, old version readable until 1970-01-01T01:00:00Z\n", out)

	fake.calls = nil
	for _, grace := range []string{"-1s", "500ms"} {
		_, err = runSecretCmd(t, "text", secretRotateCmd, secretRotate, "db/password", "--grace-period", grace)
		assert.ErrorIs(t, err, ErrSecretGracePeriodInvalid, grace)
	}
	assert.Empty(t, fake.calls)
}

func TestSecretRotationPolicySet_InvalidInterval(t *testing.T) {
	fake := withFakeSecrets(t)
	for _, args := range [][]string{
		nil, {"--interval", "30 days"}, {"--interval", "0s"}, {"--interval", "-1h"}, {"--interval", "x", "--disable"},
	} {
		_, err := runSecretCmd(t, "text", secretRotationPolicySetCmd, secretRotationPolicySet, append([]string{"db/password"}, args...)...)
		assert.ErrorIs(t, err, ErrSecretIntervalInvalid, "%q", args)
	}
	_, err := runSecretCmd(t, "text", secretRotationPolicySetCmd, secretRotationPolicySet, "db/password", "--interval", "1h", "--retain", "-1")
	require.ErrorIs(t, err, ErrSecretRetainInvalid)
	require.Empty(t, fake.calls)

	_, err = runSecretCmd(t, "text", secretRotationPolicySetCmd, secretRotationPolicySet, "db/password", "--interval", "720h", "--retain", "2")
	require.NoError(t, err)
	assert.Equal(t, &client.SecretsSetRotationPolicyRequest{Name: "db/password", Enabled: true, Interval: "720h", RetainVersions: 2}, fake.policy)

	_, err = runSecretCmd(t, "text", secretRotationPolicySetCmd, secretRotationPolicySet, "db/password", "--disable")
	require.NoError(t, err)
	assert.Equal(t, &client.SecretsSetRotationPolicyRequest{Name: "db/password"}, fake.policy)
}

func TestSecretShow_Text(t *testing.T) {
	fake := withFakeSecrets(t)
	for _, tc := range []struct {
		cmd  *cobra.Command
		verb func(context.Context, *secretRun) error
		call string
		want string
	}{
		{secretVersionsCmd, secretVersions, "versions n",
			"1  readable until 1970-01-01T01:00:00Z\n2  current  created 1970-01-01T00:01:00Z\n"},
		{secretDescribeCmd, secretDescribe, "describe n",
			"Name:            n\nCurrent version: 3\nDeleted at:      1970-01-01T00:00:00Z\nDestroyed:       1, 2\n" +
				"Metadata:        env=prod\nMetadata:        owner=billing\n"},
		{secretRotationPolicyGetCmd, secretRotationPolicyGet, "policy n",
			"Name:            n\nEnabled:         true\nInterval:        720h0m0s\nRetain versions: 2\nNext rotation:   2026-01-31T00:00:00Z\n"},
	} {
		fake.calls = nil
		out, err := runSecretCmd(t, "text", tc.cmd, tc.verb, "n")
		require.NoError(t, err)
		assert.Equal(t, []string{tc.call}, fake.calls)
		assert.Equal(t, tc.want, out)

		out, err = runSecretCmd(t, "json", tc.cmd, tc.verb, "n")
		require.NoError(t, err)
		assert.True(t, json.Valid([]byte(out)), out)
	}
}

func TestSecretDeleteAndUndelete(t *testing.T) {
	fake := withFakeSecrets(t)
	_, err := runSecretCmd(t, "text", secretDeleteCmd, secretDelete, "n")
	require.NoError(t, err)
	_, err = runSecretCmd(t, "text", secretUndeleteCmd, secretUndelete, "n")
	require.NoError(t, err)
	assert.Equal(t, []string{"soft-delete n", "undelete n"}, fake.calls)
}

// TestSecretVerbs_Failures: every verb answers with its own error around the
// service's, closes the connection, and exits with 1.
func TestSecretVerbs_Failures(t *testing.T) {
	for _, tc := range []struct {
		cmd  *cobra.Command
		verb func(context.Context, *secretRun) error
		args []string
		want error
	}{
		{secretPutCmd, secretPut, []string{"n"}, ErrPutSecretFailed},
		{secretGetCmd, secretGet, []string{"n"}, ErrGetSecretFailed},
		{secretListCmd, secretList, nil, ErrListSecretsFailed},
		{secretVersionsCmd, secretVersions, []string{"n"}, ErrListSecretVersionsFailed},
		{secretDescribeCmd, secretDescribe, []string{"n"}, ErrDescribeSecretFailed},
		{secretMetadataCmd, secretMetadata, []string{"n", "--clear"}, ErrSetSecretMetadataFailed},
		{secretDeleteCmd, secretDelete, []string{"n"}, ErrDeleteSecretFailed},
		{secretUndeleteCmd, secretUndelete, []string{"n"}, ErrUndeleteSecretFailed},
		{secretDestroyCmd, secretDestroy, []string{"n", "--all", "--yes"}, ErrDestroySecretFailed},
		{secretPurgeCmd, secretPurge, []string{"n", "--yes"}, ErrPurgeSecretFailed},
		{secretRotateCmd, secretRotate, []string{"n"}, ErrRotateSecretFailed},
		{secretRotationPolicyGetCmd, secretRotationPolicyGet, []string{"n"}, ErrGetSecretRotationPolicyFailed},
		{secretRotationPolicySetCmd, secretRotationPolicySet, []string{"n", "--disable"}, ErrSetSecretRotationPolicyFailed},
	} {
		t.Run(tc.cmd.CommandPath(), func(t *testing.T) {
			fake := withFakeSecrets(t)
			fake.err = errSecretsBoom
			withPromptInput(t, "value")
			out, err := runSecretCmd(t, "text", tc.cmd, tc.verb, tc.args...)
			require.ErrorIs(t, err, tc.want)
			require.ErrorIs(t, err, errSecretsBoom)
			assert.Empty(t, out)
			assert.Equal(t, 1, fake.closed)

			fake.err, fake.closeErr = nil, errPromptBoom
			withPromptInput(t, "value")
			_, err = runSecretCmd(t, "text", tc.cmd, tc.verb, tc.args...)
			require.ErrorIs(t, err, errPromptBoom)

			openSecretsFn = func(context.Context, *client.BackendConfig) (client.SecretsConn, error) {
				return nil, errSecretsBoom
			}
			withPromptInput(t, "value")
			_, err = runSecretCmd(t, "text", tc.cmd, tc.verb, tc.args...)
			require.ErrorIs(t, err, tc.want)
			require.ErrorIs(t, err, errSecretsBoom)
		})
	}
}

// TestSecretCmd_Exit runs the cobra commands themselves.
func TestSecretCmd_Exit(t *testing.T) {
	fake := withFakeSecrets(t)
	withGlobalConfig(t, &Config{OutputFormat: "text", Protocol: "unix"})
	assert.Equal(t, -1, captureExit(t, func() { secretDeleteCmd.Run(secretDeleteCmd, []string{"n"}) }))
	assert.Equal(t, []string{"soft-delete n"}, fake.calls)
	fake.err = errSecretsBoom
	assert.Equal(t, 1, captureExit(t, func() { secretListCmd.Run(secretListCmd, nil) }))
}
