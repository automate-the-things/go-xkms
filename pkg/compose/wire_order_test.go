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

package compose

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
)

// TestWire_KeyPoliciesWiredBeforeTheAuditSink pins the startup order of the
// key-use gate: the moment Wire installs the composition's audit sink, the
// key-policy store is already wired. A key use the service admits while
// composition runs therefore either fails closed (no sink yet) or is
// decided against the policy store; it never takes the gate's no-store
// branch with a sink in place, which admits every use.
func TestWire_KeyPoliciesWiredBeforeTheAuditSink(t *testing.T) {
	svc := hostdeps.NewService(t)
	deps := fullDeps(t, svc)
	deps.KeyUseAudit = &audittest.Recorder{}
	st, err := Build(context.Background(), deps)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.NotNil(t, st.KeyPolicies)
	require.NotNil(t, st.KeyUseAudit)

	var sinkWired bool
	wireStep = func(step string) {
		if step != wireStepKeyUseAudit {
			return
		}
		sinkWired = true
		require.NotNil(t, svc.KeyPolicyStore(),
			"the audit sink is live while no key-policy store is wired: a concurrent key use is admitted unchecked")
	}
	t.Cleanup(func() { wireStep = nil })

	st.Wire(svc)
	require.True(t, sinkWired, "Wire installs the composition's audit sink")
	require.Same(t, st.KeyPolicies, svc.KeyPolicyStore())
}
