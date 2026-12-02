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

package qrdb

import (
	"context"
	"crypto/sha256"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbbackend "github.com/jeremyhahn/go-qrdb/sdk/go/backend"
	qrdbsm "github.com/jeremyhahn/go-qrdb/sdk/go/statemachine"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFactoryEmbeddedTransport builds the embedded transport with the same arguments newEmbedded passes.
func newFactoryEmbeddedTransport(t *testing.T) *embedded.Transport {
	t.Helper()
	fsm := &syncStateMachine{kv: qrdbsm.NewKVStateMachine(qrdbsm.NewDiskBackend(qrdbstorage.NewMemoryStorage()))}
	host := qrdbbackend.NewLocalBackend(fsm)
	tr, err := embedded.New(qrdbsdk.NewKVService(host, 1), qrdbsdk.NewAdminService(host))
	require.NoError(t, err)
	return tr
}

// This pins the unconfigured factory transport only; it never reaches factor verification.
func TestFactoryEmbeddedTransport_LoginRefusedForEveryFactorType(t *testing.T) {
	types := []transport.FactorType{
		transport.FactorTypeMTLS,
		transport.FactorTypeFIDO2,
		transport.FactorTypePIV,
		transport.FactorTypePKCS11,
	}
	lookup := sha256.Sum256([]byte("unregistered credential"))
	for _, ft := range types {
		t.Run(string(ft), func(t *testing.T) {
			tr := newFactoryEmbeddedTransport(t)
			ctx := context.Background()
			login := tr.LoginClient()
			require.NotNil(t, login)

			// BeginLogin only opens a challenge; the refusal is asserted on FinishLogin.
			begin, beginErr := login.BeginLogin(ctx, transport.BeginLoginRequest{Type: ft})
			sessionID := "session"
			if beginErr == nil && begin != nil && begin.SessionID != "" {
				sessionID = begin.SessionID
			}

			finish, err := login.FinishLogin(ctx, transport.FinishLoginRequest{
				SessionID: sessionID,
				Type:      ft,
				LookupKey: lookup[:],
			})
			require.Error(t, err, "FinishLogin without a signature must be refused")
			if finish != nil {
				assert.Empty(t, finish.Bearer, "a refused login must not issue a bearer")
			}

			resp, err := tr.LoginAuthFactor(ctx, &transport.AuthFactorLoginRequest{Type: string(ft), LookupKey: lookup[:]})
			require.Error(t, err, "LoginAuthFactor must be refused")
			assert.Nil(t, resp)
		})
	}
}
