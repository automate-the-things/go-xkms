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

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestWire_NoCompositionSinkKeepsHostSink pins that a module composed
// without an audit sink (no QRDB client) leaves the host's key-use audit sink
// in place: a key use after the wiring still reaches the host sink.
func TestWire_NoCompositionSinkKeepsHostSink(t *testing.T) {
	svc := hostdeps.NewService(t)
	host := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(host)

	st, err := Build(context.Background(), Deps{Service: svc})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.Nil(t, st.KeyUseAudit, "no composition sink without a QRDB client")
	st.Wire(svc)

	ctx := context.Background()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: hostdeps.BackendName, KeyID: "signer", KeyType: "signing", Algorithm: "ecdsa",
	})
	require.NoError(t, err)
	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: hostdeps.BackendName, KeyID: "signer", Data: []byte("data")})
	require.NoError(t, err, "the host sink still audits the key use")

	var uses int
	for _, ev := range host.Events() {
		if ev.Action == xkms.KeyUseAuditAction && ev.ResourceID == "signer" {
			uses++
		}
	}
	require.Equal(t, 1, uses, "the sign reaches the host sink")
}

// TestBuild_CredentialAuditIsNotTheKeyUseSink pins that Deps.Audit, the OIDC
// credential event sink, is not taken as the key-use audit sink: the two
// trails are supplied separately, so wiring key-use auditing does not start
// publishing credential events, and credential auditing does not receive
// key-use decisions.
func TestBuild_CredentialAuditIsNotTheKeyUseSink(t *testing.T) {
	svc := hostdeps.NewService(t)
	credentials := &audittest.Recorder{}

	st, err := Build(context.Background(), Deps{Service: svc, Audit: credentials})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.Nil(t, st.KeyUseAudit, "the credential sink is not the key-use sink")

	keyUses := &audittest.Recorder{}
	st2, err := Build(context.Background(), Deps{Service: svc, KeyUseAudit: keyUses})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st2.Close()) })
	require.Same(t, keyUses, st2.KeyUseAudit, "the key-use sink is supplied on its own")
}
