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

package authenticator

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// refusalAuditLogger is a recordingAuditLogger that also records refusals.
type refusalAuditLogger struct {
	recordingAuditLogger
	refused [][2]string
}

func (l *refusalAuditLogger) LogCredentialRefused(rpID, setting string) error {
	l.refused = append(l.refused, [2]string{rpID, setting})
	return l.failWith
}

var _ credentialRefusalAuditor = (*refusalAuditLogger)(nil)

func newResidentKeyAuth(t *testing.T, required bool) (*Authenticator, *countingUserPresenceHandler, *refusalAuditLogger) {
	t.Helper()
	presence := &countingUserPresenceHandler{approve: true}
	cfg := DefaultConfig()
	cfg.Storage = NewMemoryStorage()
	cfg.UserPresenceHandler = presence
	cfg.RequireResidentKey = required
	auth, err := NewAuthenticator(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })
	audit := &refusalAuditLogger{}
	auth.SetAuditLogger(audit)
	return auth, presence, audit
}

// residentKeyCBOR encodes a registration at example.com. A nil options map
// leaves the options out, a nil pinParam leaves pinUvAuthParam out.
func residentKeyCBOR(t *testing.T, options map[string]bool, pinParam []byte) []byte {
	t.Helper()
	req := map[int]any{
		makeCredentialKeyClientDataHash: protectCDH(),
		makeCredentialKeyRP:             map[string]any{"id": "example.com", "name": "Example"},
		makeCredentialKeyUser:           map[string]any{"id": []byte("user"), "name": "user"},
		makeCredentialKeyPubKeyCredParams: []map[string]any{
			{"type": "public-key", "alg": COSEAlgES256},
		},
	}
	if options != nil {
		req[makeCredentialKeyOptions] = options
	}
	if pinParam != nil {
		req[makeCredentialKeyPINUVAuthParam] = pinParam
		req[makeCredentialKeyPINUVAuthProtocol] = 1
	}
	data, err := cbor.Marshal(req)
	require.NoError(t, err)
	return data
}

// registerPaths are the two ways a registration reaches the authenticator.
var registerPaths = map[string]func(*testing.T, *Authenticator, map[string]bool) error{
	"CTAP2": func(t *testing.T, a *Authenticator, options map[string]bool) error {
		resp, err := a.ProcessCBOR(CmdMakeCredential, residentKeyCBOR(t, options, nil))
		require.NotEmpty(t, resp)
		if errors.Is(err, ErrOperationDenied) {
			require.Equal(t, []byte{StatusOperationDenied}, resp)
		}
		return err
	},
	"Go API": func(t *testing.T, a *Authenticator, options map[string]bool) error {
		_, err := a.MakeCredential(protectCDH(), RelyingParty{ID: "example.com", Name: "Example"},
			protectUser(), protectParams(), &MakeCredentialOptions{Options: options})
		return err
	},
}

func TestRequireResidentKey_MakeCredential(t *testing.T) {
	cases := []struct {
		name         string
		required     bool
		options      map[string]bool
		refused      bool
		discoverable int
	}{
		{"required, rk true", true, map[string]bool{"rk": true}, false, 1},
		{"required, rk false", true, map[string]bool{"rk": false}, true, 0},
		{"required, no rk", true, nil, true, 0},
		{"not required, rk true", false, map[string]bool{"rk": true}, false, 1},
		{"not required, rk false", false, map[string]bool{"rk": false}, false, 0},
		{"not required, no rk", false, nil, false, 0},
	}
	for path, register := range registerPaths {
		for _, tc := range cases {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				auth, presence, audit := newResidentKeyAuth(t, tc.required)

				err := register(t, auth, tc.options)

				stored, countErr := auth.storage.Count()
				require.NoError(t, countErr)
				discoverable, countErr := auth.storage.CountDiscoverable()
				require.NoError(t, countErr)
				require.Equal(t, tc.discoverable, discoverable)

				if tc.refused {
					require.ErrorIs(t, err, ErrOperationDenied)
					require.Zero(t, stored, "a refused registration stores nothing")
					require.Zero(t, presence.calls(), "a refused registration does not ask the user")
					require.Equal(t, [][2]string{{"example.com", "require-resident-key"}}, audit.refused)
					require.Empty(t, audit.credentials)
					return
				}
				require.NoError(t, err)
				require.Equal(t, 1, stored)
				require.Equal(t, 1, presence.calls())
				require.Empty(t, audit.refused)
				require.Len(t, audit.credentials, 1)
			})
		}
	}
}

// TestRequireResidentKey_RefusedBeforeEveryPrompt covers the two prompts that
// come before the ordinary presence gate: the zero-length pinUvAuthParam, and
// the intent check of an authenticator with a PIN.
func TestRequireResidentKey_RefusedBeforeEveryPrompt(t *testing.T) {
	t.Run("zero-length pinUvAuthParam", func(t *testing.T) {
		auth, presence, audit := newResidentKeyAuth(t, true)
		_, err := auth.ProcessCBOR(CmdMakeCredential, residentKeyCBOR(t, nil, []byte{}))
		require.ErrorIs(t, err, ErrOperationDenied)
		require.Zero(t, presence.calls())
		require.Len(t, audit.refused, 1)
	})
	t.Run("intent check", func(t *testing.T) {
		auth, presence, audit := newResidentKeyAuth(t, true)
		require.NoError(t, auth.SetInitialPIN([]byte("123456")))
		auth.SetEnableUserIntentCheck(true)
		before := presence.calls()
		_, err := auth.ProcessCBOR(CmdMakeCredential, residentKeyCBOR(t, nil, nil))
		require.ErrorIs(t, err, ErrOperationDenied)
		require.Equal(t, before, presence.calls())
		require.Len(t, audit.refused, 1)
	})
}

// TestRequireResidentKey_RefusalStandsWithoutAudit proves that neither a
// failed audit write nor a logger that cannot record a refusal lets the
// registration through.
func TestRequireResidentKey_RefusalStandsWithoutAudit(t *testing.T) {
	loggers := map[string]AuditLogger{
		"failing":           &refusalAuditLogger{recordingAuditLogger: recordingAuditLogger{failWith: errors.New("audit down")}},
		"no refusal method": &recordingAuditLogger{},
		"nil":               nil,
	}
	for name, logger := range loggers {
		t.Run(name, func(t *testing.T) {
			auth, _, _ := newResidentKeyAuth(t, true)
			auth.SetAuditLogger(logger)
			_, err := auth.ProcessCBOR(CmdMakeCredential, residentKeyCBOR(t, nil, nil))
			require.ErrorIs(t, err, ErrOperationDenied)
		})
	}
}

// TestRequireResidentKey_ExistingCredentialStillSignsIn proves the setting
// acts on registration only.
func TestRequireResidentKey_ExistingCredentialStillSignsIn(t *testing.T) {
	auth, _, audit := newResidentKeyAuth(t, false)
	resp, err := auth.MakeCredential(protectCDH(), RelyingParty{ID: "example.com", Name: "Example"},
		protectUser(), protectParams(), nil)
	require.NoError(t, err)
	data, err := ParseAuthData(resp.AuthData)
	require.NoError(t, err)

	require.NoError(t, auth.SetRequireResidentKey(true))
	_, err = auth.GetAssertion(protectCDH(), "example.com",
		[]CredentialDescriptor{{Type: "public-key", ID: data.CredentialID}}, nil)
	require.NoError(t, err)
	require.Empty(t, audit.refused)
}

func TestRequireResidentKey_ContradictionRefusedAtStart(t *testing.T) {
	cfg := DefaultConfig()
	require.False(t, cfg.RequireResidentKey, "the setting is off by default")
	cfg.Storage = NewMemoryStorage()
	cfg.UserPresenceHandler = NewAutoGrantHandler()
	cfg.EnableResidentKey = false
	cfg.RequireResidentKey = true

	_, err := NewAuthenticator(cfg)
	require.ErrorIs(t, err, errResidentKeyRequiredButDisabled)
	require.ErrorContains(t, err, "require-resident-key")
	require.ErrorContains(t, err, "enable-resident-key")
}

func TestSetRequireResidentKey(t *testing.T) {
	auth, _, _ := newResidentKeyAuth(t, false)
	register := registerPaths["CTAP2"]

	require.NoError(t, auth.SetRequireResidentKey(true))
	require.True(t, auth.Config().RequireResidentKey)
	require.ErrorIs(t, register(t, auth, nil), ErrOperationDenied)

	require.NoError(t, auth.SetRequireResidentKey(false))
	require.False(t, auth.Config().RequireResidentKey)
	require.NoError(t, register(t, auth, nil))

	auth.config.EnableResidentKey = false
	require.ErrorIs(t, auth.SetRequireResidentKey(true), errResidentKeyRequiredButDisabled)
	require.False(t, auth.Config().RequireResidentKey, "a refused change leaves the setting as it was")
	require.NoError(t, auth.SetRequireResidentKey(false))
}

// TestSetRequireResidentKey_Concurrent is for the race detector: the setter
// runs while the transport registers.
func TestSetRequireResidentKey_Concurrent(t *testing.T) {
	auth, _, _ := newResidentKeyAuth(t, false)
	data := residentKeyCBOR(t, map[string]bool{"rk": true}, nil)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 20 {
			if err := auth.SetRequireResidentKey(i%2 == 0); err != nil {
				t.Error(err)
			}
		}
	})
	for range 10 {
		_, err := auth.ProcessCBOR(CmdMakeCredential, data)
		require.NoError(t, err)
	}
	wg.Wait()
}

func TestRequireResidentKey_ConfigKeys(t *testing.T) {
	var fromYAML, fromJSON Config
	require.NoError(t, yaml.Unmarshal([]byte("require-resident-key: true"), &fromYAML))
	require.True(t, fromYAML.RequireResidentKey)
	require.NoError(t, json.Unmarshal([]byte(`{"require_resident_key":true}`), &fromJSON))
	require.True(t, fromJSON.RequireResidentKey)
}

func TestRequireResidentKey_PolicyDocument(t *testing.T) {
	provider, err := NewSoftwarePolicyProvider(make([]byte, 32))
	require.NoError(t, err)
	cfg := testPolicyConfig()
	cfg.RequireResidentKey = true
	manager := NewPolicyManager(cfg, provider)
	state := NewAuthenticatorState()
	require.NoError(t, manager.Sign(state))

	canonical, err := state.SignedPolicyFields.Canonical()
	require.NoError(t, err)
	require.Contains(t, string(canonical), `"requireResidentKey":true`)
	var decoded PolicyFields
	require.NoError(t, json.Unmarshal(canonical, &decoded))
	require.Equal(t, *state.SignedPolicyFields, decoded)

	diag, err := manager.Verify(state)
	require.NoError(t, err)
	require.True(t, diag.Valid)

	cfg.RequireResidentKey = false
	diag, err = manager.Verify(state)
	require.ErrorIs(t, err, ErrPolicyTampered)
	require.Equal(t, []PolicyMismatch{{Field: "requireResidentKey", Expected: true, Actual: false}}, diag.Mismatches)
}
