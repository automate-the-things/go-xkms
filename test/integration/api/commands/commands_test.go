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

package commands

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPolicyFollowUpsUseCreatedPolicyName checks every TPM policy command names
// the policy tpm-policy-create made on the same transport and run.
func TestPolicyFollowUpsUseCreatedPolicyName(t *testing.T) {
	const policyArg = "Policy name"
	runID := int64(42)
	keyIDs := uniqueKeyIDs(runID)
	workDir := t.TempDir()
	runner := &TestRunner{}

	for _, protocol := range []ProtocolType{ProtocolREST, ProtocolGRPC} {
		var created string
		var followUps []CommandDefinition
		for _, cmd := range PolicyCommands() {
			named := slices.ContainsFunc(cmd.RequiredArgs, func(a ArgDefinition) bool {
				return a.IsPositional && a.Description == policyArg
			})
			if !named {
				continue
			}
			if cmd.Name == "tpm-policy-create" {
				created = commandOverrides(cmd, protocol, runID, keyIDs, workDir, nil)[policyArg]
				continue
			}
			followUps = append(followUps, cmd)
		}
		require.NotEmpty(t, created, "tpm-policy-create resolves no per-run policy name on %s", protocol)
		require.NotEmpty(t, followUps, "no named TPM policy follow-up command")

		for _, cmd := range followUps {
			overrides := commandOverrides(cmd, protocol, runID, keyIDs, workDir, nil)
			assert.Equal(t, created, overrides[policyArg],
				"%s on %s names a policy tpm-policy-create did not make", cmd.Name, protocol)
			assert.Contains(t, runner.BuildCommandArgs(cmd, overrides), created,
				"%s on %s argv lacks the created policy name", cmd.Name, protocol)
		}
	}
}

// TestClusterWorkflowRemovesSpareBeforeAdd checks the existing spare replica is
// removed before it is added back.
func TestClusterWorkflowRemovesSpareBeforeAdd(t *testing.T) {
	names := make([]string, 0)
	for _, cmd := range ClusterCommands() {
		names = append(names, cmd.Name)
	}
	remove := slices.Index(names, "cluster-remove")
	add := slices.Index(names, "cluster-add")
	require.NotEqual(t, -1, remove, "cluster-remove not defined")
	require.NotEqual(t, -1, add, "cluster-add not defined")
	assert.Less(t, remove, add, "cluster workflow adds the existing spare replica before removing it: %v", names)
}

func TestRequiredBooleanFlagsEmittedBare(t *testing.T) {
	r := &TestRunner{}
	for _, cmd := range AllCommands() {
		for _, arg := range cmd.RequiredArgs {
			if !arg.IsBoolean {
				continue
			}
			args := r.BuildCommandArgs(cmd, map[string]string{})
			i := slices.Index(args, "--"+arg.Flag)
			require.NotEqual(t, -1, i, "%s: --%s missing from %v", cmd.Name, arg.Flag, args)
			if i+1 < len(args) {
				assert.NotEqual(t, "", args[i+1], "%s: --%s followed by an empty argument: %q", cmd.Name, arg.Flag, args)
			}
		}
	}
	for _, cmd := range UserCommands() {
		if cmd.Name != "user-update" {
			continue
		}
		args := r.BuildCommandArgs(cmd, map[string]string{"Username": "u1"})
		assert.Equal(t, []string{"user", "update", "u1", "--enable"}, args)
	}
}
