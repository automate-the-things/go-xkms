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

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func wrapAs(ctx context.Context, svc *XKMSService) error {
	_, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", WrappingKeyBackend: "software", TargetKeyID: "target", TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	return err
}

// A key use whose identity names no subject, on a service that is not a local
// one, is recorded under the unauthenticated subject: no key-use event has an
// empty actor.
func TestKeyUseAudit_NoPrincipalNamesTheUnauthenticatedSubject(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, _ := auditedWrap(t, rec)

	require.NoError(t, wrapAs(auth.WithIdentity(context.Background(), &auth.Identity{}), svc))
	events := keyUseEvents(rec, "kek")
	require.Len(t, events, 1)
	assert.Equal(t, KeyUseUnauthenticatedSubject, events[0].Subject)
}

// A verb called with no identity is refused before the key is used, and the
// in-process mark does not stand in for one: it only names an event's actor.
// Neither call is recorded as a use.
func TestKeyUseAudit_VerbWithNoIdentityIsRefusedAndNoUse(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"no identity":  context.Background(),
		"local caller": auth.WithLocalCaller(context.Background()),
	} {
		t.Run(name, func(t *testing.T) {
			rec := &audittest.Recorder{}
			svc, _ := auditedWrap(t, rec)

			require.ErrorIs(t, wrapAs(ctx, svc), auth.ErrUnauthenticated)
			assert.Empty(t, keyUseEvents(rec, "kek"))
		})
	}
}

// The recorded actor of a use that reaches the gate with no identity: the
// local service subject for a marked in-process call, the unauthenticated
// subject for an unmarked one.
func TestKeyUseAudit_LocalCallerNamesTheLocalSubject(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"local caller": {auth.WithLocalCaller(context.Background()), auth.LocalServiceSubject},
		"unmarked":     {context.Background(), KeyUseUnauthenticatedSubject},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &audittest.Recorder{}
			svc, _ := auditedWrap(t, rec)
			k, err := svc.resolveKeyIn(systemCtx(), "software", "kek")
			require.NoError(t, err)

			require.NoError(t, svc.auditKeyUse(tc.ctx, k, keypolicy.OpWrapKey, "1", audit.OutcomeAllow, KeyUseReasonAllowed))
			events := keyUseEvents(rec, "kek")
			require.Len(t, events, 1)
			assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
			assert.Equal(t, tc.want, events[0].Subject)
		})
	}
}
