package commands

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func acmeDef(t *testing.T, name string) CommandDefinition {
	t.Helper()
	for _, cmd := range ACMECommands() {
		if cmd.Name == name {
			return cmd
		}
	}
	t.Fatalf("%s has no ACMECommands entry", name)
	return CommandDefinition{}
}

func TestACMEEABCreate_CapturesKeyID(t *testing.T) {
	create := acmeDef(t, "acme-eab-create")
	require.NotNil(t, create.Capture, "acme-eab-create captures no key ID")
	require.NotEmpty(t, create.CaptureAs, "acme-eab-create names no capture placeholder")

	out := "EAB key created\n  Key ID:    kid-123\n  MAC Key:   bWFjLWtleQ\n"
	got, err := create.Capture(out)
	require.NoError(t, err)
	assert.Equal(t, "kid-123", got)

	_, err = create.Capture("EAB key created\n  MAC Key:   bWFjLWtleQ\n")
	assert.Error(t, err, "output without a Key ID line must not capture")
}

func TestCommandOverrides_SubstitutesCapturedValues(t *testing.T) {
	create := acmeDef(t, "acme-eab-create")
	runner := &TestRunner{}
	runID := int64(42)
	dir := t.TempDir()
	for _, name := range []string{"acme-eab-get", "acme-eab-delete"} {
		cmd := acmeDef(t, name)
		captured := map[string]string{create.CaptureAs: "kid-123"}
		argv := runner.BuildCommandArgs(cmd, commandOverrides(cmd, ProtocolREST, runID, uniqueKeyIDs(runID), dir, captured))
		assert.Contains(t, argv, "kid-123", "%s argv lacks the captured key ID", name)
		assert.NotContains(t, argv, "it-acme-eab", "%s still names the fixed key ID", name)
		assert.NotContains(t, argv, create.CaptureAs, "%s still names the placeholder", name)
		_, pending := pendingCapture(cmd, captured)
		assert.False(t, pending, "%s waits on a value already captured", name)

		empty := map[string]string{}
		argv = runner.BuildCommandArgs(cmd, commandOverrides(cmd, ProtocolREST, runID, uniqueKeyIDs(runID), dir, empty))
		assert.Contains(t, argv, create.CaptureAs, "%s without a capture should keep the placeholder", name)
		step, pending := pendingCapture(cmd, empty)
		assert.True(t, pending, "%s with no captured key ID would call the server with the placeholder", name)
		assert.Equal(t, "acme-eab-create", step)
	}

	// The tenant flag names the per-transport tenant tenant-create made.
	cmd := acmeDef(t, "acme-eab-get")
	argv := strings.Join(runner.BuildCommandArgs(cmd, commandOverrides(cmd, ProtocolREST, runID, uniqueKeyIDs(runID), dir, nil)), " ")
	assert.Contains(t, argv, perTransportNames(ProtocolREST, runID)["it-tenant"])
}
