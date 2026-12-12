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
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func wrapAs(ctx context.Context, svc *XKMSService) error {
	_, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", WrappingKeyBackend: "software", TargetKeyID: "target", TargetKeyBackend: "software", Algorithm: string(types.WrapAESKW),
	})
	return err
}

// A key use whose context names no principal, on a service that is not a
// local one, is recorded under the unauthenticated subject: no key-use
// event has an empty actor.
func TestKeyUseAudit_NoPrincipalNamesTheUnauthenticatedSubject(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"no identity":         context.Background(),
		"identity no subject": auth.WithIdentity(context.Background(), &auth.Identity{}),
	} {
		t.Run(name, func(t *testing.T) {
			rec := &audittest.Recorder{}
			svc, _ := auditedWrap(t, rec)

			require.NoError(t, wrapAs(ctx, svc))
			events := keyUseEvents(rec, "kek")
			require.Len(t, events, 1)
			assert.Equal(t, KeyUseUnauthenticatedSubject, events[0].Subject)
		})
	}
}

// A trusted in-process call with no identity is recorded under the local
// service subject.
func TestKeyUseAudit_LocalCallerNamesTheLocalSubject(t *testing.T) {
	rec := &audittest.Recorder{}
	svc, _ := auditedWrap(t, rec)

	require.NoError(t, wrapAs(auth.WithLocalCaller(context.Background()), svc))
	events := keyUseEvents(rec, "kek")
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
	assert.Equal(t, auth.LocalServiceSubject, events[0].Subject)
}
