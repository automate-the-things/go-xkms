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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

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

// TestRequireResidentKey_SelectionProbeAnswered proves that the setting does
// not reach the CTAP 2.0 device selection probe, a registration with a
// zero-length pinUvAuthParam: it asks for a touch, then gives the PIN status it
// gives without the setting, and creates nothing, through either entry. A real
// registration without rk is still refused on the same authenticator.
func TestRequireResidentKey_SelectionProbeAnswered(t *testing.T) {
	probes := map[string]func(*testing.T, *Authenticator, byte) error{
		"CTAP2": func(t *testing.T, a *Authenticator, status byte) error {
			resp, err := a.ProcessCBOR(CmdMakeCredential, residentKeyCBOR(t, nil, []byte{}))
			require.Equal(t, []byte{status}, resp)
			return err
		},
		"Go API": func(t *testing.T, a *Authenticator, _ byte) error {
			resp, err := a.MakeCredential(protectCDH(), RelyingParty{ID: "example.com", Name: "Example"},
				protectUser(), protectParams(), &MakeCredentialOptions{PINUVAuthParam: []byte{}})
			require.Nil(t, resp)
			return err
		},
	}
	for _, tc := range []struct {
		name   string
		pinSet bool
		want   error
		status byte
	}{
		{"no PIN set", false, ErrPINNotSet, StatusPINNotSet},
		{"PIN set", true, ErrPINInvalid, StatusPINInvalid},
	} {
		for path, probe := range probes {
			for _, required := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s, required=%t", path, tc.name, required), func(t *testing.T) {
					auth, presence, audit := newResidentKeyAuth(t, required)
					if tc.pinSet {
						require.NoError(t, auth.SetInitialPIN([]byte("123456")))
					}
					before := presence.calls()

					err := probe(t, auth, tc.status)
					require.ErrorIs(t, err, tc.want)
					require.Equal(t, before+1, presence.calls(), "the probe asks for one touch")
					require.Empty(t, audit.refused)
					stored, err := auth.storage.Count()
					require.NoError(t, err)
					require.Zero(t, stored)

					if required {
						err = registerPaths[path](t, auth, nil)
						require.ErrorIs(t, err, ErrOperationDenied)
						require.Equal(t, before+1, presence.calls())
						require.Len(t, audit.refused, 1)
					}
				})
			}
		}
	}
}

// TestMakeCredential_SelectionOutlivesCancelledCommand cancels a CTAP selection
// while one started by the Go method waits for its touch. The command ends; the
// other selection still waits, and the touch answers it.
func TestMakeCredential_SelectionOutlivesCancelledCommand(t *testing.T) {
	h := newSelUPHandler()
	auth := newSelectionTestAuthenticator(t, h, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	command := runAsync(ctx, auth, CmdMakeCredential, selMakeCredentialData(t, true))
	h.waitStarted(t)
	method := make(chan selResult, 1)
	go func() {
		_, err := auth.MakeCredential(protectCDH(), RelyingParty{ID: "example.com", Name: "Example"},
			protectUser(), protectParams(), &MakeCredentialOptions{PINUVAuthParam: []byte{}})
		method <- selResult{err: err}
	}()
	h.waitStarted(t)

	cancel()
	require.Equal(t, byte(StatusKeepaliveCancel), awaitStatus(t, command))
	requireNoAnswer(t, method, "selection of the Go method after another command was cancelled")

	h.decide <- selDecision{approve: true}
	select {
	case got := <-method:
		require.ErrorIs(t, got.err, ErrPINNotSet)
	case <-time.After(5 * time.Second):
		t.Fatal("the touch did not answer the selection of the Go method")
	}
}

// TestRequireResidentKey_RefusedBeforeEveryPrompt covers the prompt a
// registration can meet before the ordinary presence gate: the intent check of
// an authenticator with a PIN.
func TestRequireResidentKey_RefusedBeforeEveryPrompt(t *testing.T) {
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

// captureDefaultLog sends the process-wide slog logger to a buffer until the
// test ends, so the caller must not run in parallel.
func captureDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

// TestRequireResidentKey_RefusalAlwaysRecorded proves that a refusal no audit
// logger recorded is a warning that names the site and the setting: in
// Config.Logger when there is one, in the process-wide logger otherwise.
func TestRequireResidentKey_RefusalAlwaysRecorded(t *testing.T) {
	const warning = `level=WARN msg="MakeCredential refused: the credential is not resident" rp=example.com setting=require-resident-key`
	refuse := func(t *testing.T, audit AuditLogger, logger *slog.Logger) {
		t.Helper()
		auth, _, _ := newResidentKeyAuth(t, true)
		auth.SetAuditLogger(audit)
		auth.logger = logger
		_, err := auth.ProcessCBOR(CmdMakeCredential, residentKeyCBOR(t, nil, nil))
		require.ErrorIs(t, err, ErrOperationDenied)
	}

	t.Run("no audit logger", func(t *testing.T) {
		logs := captureDefaultLog(t)
		refuse(t, nil, nil)
		require.Equal(t, 1, strings.Count(logs.String(), warning), logs.String())
	})
	t.Run("audit logger without the method", func(t *testing.T) {
		logs := captureDefaultLog(t)
		refuse(t, &recordingAuditLogger{}, nil)
		require.Equal(t, 1, strings.Count(logs.String(), warning), logs.String())
	})
	t.Run("failed audit write", func(t *testing.T) {
		logs := captureDefaultLog(t)
		refuse(t, &refusalAuditLogger{recordingAuditLogger: recordingAuditLogger{failWith: errors.New("audit down")}}, nil)
		require.Equal(t, 1, strings.Count(logs.String(), warning), logs.String())
		require.Contains(t, logs.String(), "audit down")
	})
	t.Run("audited", func(t *testing.T) {
		logs := captureDefaultLog(t)
		audit := &refusalAuditLogger{}
		refuse(t, audit, nil)
		require.Len(t, audit.refused, 1)
		require.Empty(t, logs.String())
	})
	t.Run("configured logger", func(t *testing.T) {
		logs := captureDefaultLog(t)
		var own bytes.Buffer
		refuse(t, nil, slog.New(slog.NewTextHandler(&own, nil)))
		require.Equal(t, 1, strings.Count(own.String(), warning), own.String())
		require.Empty(t, logs.String())
	})
	atError := func(own *bytes.Buffer) *slog.Logger {
		return slog.New(slog.NewTextHandler(own, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	t.Run("configured logger drops warnings", func(t *testing.T) {
		logs := captureDefaultLog(t)
		var own bytes.Buffer
		refuse(t, nil, atError(&own))
		require.Equal(t, 1, strings.Count(logs.String(), warning), logs.String())
		require.Empty(t, own.String())
	})
	t.Run("configured logger drops warnings, failed audit write", func(t *testing.T) {
		logs := captureDefaultLog(t)
		var own bytes.Buffer
		refuse(t, &refusalAuditLogger{recordingAuditLogger: recordingAuditLogger{failWith: errors.New("audit down")}}, atError(&own))
		require.Equal(t, 1, strings.Count(logs.String(), warning), logs.String())
		require.Contains(t, own.String(), "audit down", "the configured logger takes the error")
	})
	t.Run("configured logger drops warnings, audited", func(t *testing.T) {
		logs := captureDefaultLog(t)
		var own bytes.Buffer
		audit := &refusalAuditLogger{}
		refuse(t, audit, atError(&own))
		require.Len(t, audit.refused, 1)
		require.Empty(t, logs.String())
		require.Empty(t, own.String())
	})
}

// TestRequireResidentKey_RefusalRecordedAboveWarn proves that the level of the
// loggers does not lose a refusal: when both drop its level, the message is
// written once, with the site and the setting, by the first logger that takes a
// higher one.
func TestRequireResidentKey_RefusalRecordedAboveWarn(t *testing.T) {
	const (
		refusal = `msg="MakeCredential refused: the credential is not resident" rp=example.com setting=require-resident-key`
		unaudit = `msg="MakeCredential refusal could not be audited" rp=example.com setting=require-resident-key error="audit down"`
		above   = slog.LevelError + 1
		off     = slog.Level(math.MaxInt)
	)
	for _, tc := range []struct {
		name string
		// own is the level of Config.Logger, nil for no logger.
		own     slog.Leveler
		process slog.Level
		inOwn   int
	}{
		{"both above WARN", slog.LevelError, slog.LevelError, 1},
		{"both above ERROR", above, above, 1},
		{"configured above ERROR, process-wide above WARN", above, slog.LevelError, 0},
		{"both at the highest level", off, off, 1},
		{"no configured logger, process-wide above WARN", nil, slog.LevelError, 0},
		{"no configured logger, process-wide above ERROR", nil, above, 0},
	} {
		for _, auditFails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, audit fails=%t", tc.name, auditFails), func(t *testing.T) {
				var own, process bytes.Buffer
				previous := slog.Default()
				t.Cleanup(func() { slog.SetDefault(previous) })
				auth, _, _ := newResidentKeyAuth(t, true)
				auth.SetAuditLogger(nil)
				messages := []string{refusal}
				if auditFails {
					auth.SetAuditLogger(&refusalAuditLogger{recordingAuditLogger: recordingAuditLogger{failWith: errors.New("audit down")}})
					messages = append(messages, unaudit)
				}
				if tc.own != nil {
					auth.logger = slog.New(slog.NewTextHandler(&own, &slog.HandlerOptions{Level: tc.own}))
				}
				slog.SetDefault(slog.New(slog.NewTextHandler(&process, &slog.HandlerOptions{Level: tc.process})))

				_, err := auth.ProcessCBOR(CmdMakeCredential, residentKeyCBOR(t, nil, nil))
				require.ErrorIs(t, err, ErrOperationDenied)

				both := own.String() + process.String()
				for _, message := range messages {
					require.Equal(t, tc.inOwn, strings.Count(own.String(), message), own.String())
					require.Equal(t, 1, strings.Count(both, message), both)
				}
				require.Equal(t, len(messages), strings.Count(both, "\n"), both)
			})
		}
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

// TestPolicySetters_Concurrent is for the race detector: the four policy
// setters run while every command that reads one of the settings is handled,
// through both entries where there are two.
func TestPolicySetters_Concurrent(t *testing.T) {
	provider, err := NewSoftwarePolicyProvider(make([]byte, 32))
	require.NoError(t, err)
	cfg := DefaultConfig()
	cfg.Storage = NewMemoryStorage()
	cfg.UserPresenceHandler = NewAutoGrantHandler()
	cfg.EnableLargeBlobs = true
	cfg.PolicyIntegrityProvider = provider
	auth, err := NewAuthenticator(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })

	options := map[string]bool{"rk": true}
	makeCredential := residentKeyCBOR(t, options, nil)
	getAssertion, err := cbor.Marshal(map[int]any{
		getAssertionParamRPID:           "example.com",
		getAssertionParamClientDataHash: protectCDH(),
	})
	require.NoError(t, err)
	require.NoError(t, registerPaths["CTAP2"](t, auth, options))

	setters := map[string]func(bool) error{
		"SetRequireResidentKey":    auth.SetRequireResidentKey,
		"SetAlwaysUV":              func(on bool) error { auth.SetAlwaysUV(on); return nil },
		"SetRequireUserPresence":   func(on bool) error { auth.SetRequireUserPresence(on); return nil },
		"SetEnableUserIntentCheck": func(on bool) error { auth.SetEnableUserIntentCheck(on); return nil },
	}
	readers := map[string]func() error{
		"registration": func() error {
			_, err := auth.ProcessCBOR(CmdMakeCredential, makeCredential)
			return err
		},
		"registration, Go API": func() error {
			_, err := auth.MakeCredential(protectCDH(), RelyingParty{ID: "example.com", Name: "Example"},
				protectUser(), protectParams(), &MakeCredentialOptions{Options: options})
			return err
		},
		"sign-in": func() error {
			_, err := auth.ProcessCBOR(CmdGetAssertion, getAssertion)
			return err
		},
		"information": func() error {
			_, err := auth.ProcessCBOR(CmdGetInfo, nil)
			return err
		},
		"large blob authorization": func() error {
			// Without a PIN, only AlwaysUV asks for a pinUvAuthParam.
			if err := auth.verifyLargeBlobsWriteAuth(&largeBlobsRequest{}); !errors.Is(err, ErrPINRequired) {
				return err
			}
			return nil
		},
		"policy signature": func() error {
			return auth.PolicyManager().Sign(NewAuthenticatorState())
		},
	}

	stop := make(chan struct{})
	var setting, reading sync.WaitGroup
	for name, set := range setters {
		setting.Go(func() {
			for on := true; ; on = !on {
				select {
				case <-stop:
					return
				default:
				}
				if err := set(on); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	}
	for name, read := range readers {
		reading.Go(func() {
			// Few rounds: each registration and sign-in keeps locked memory,
			// and all tests of the package share one limit.
			for range 2 {
				if err := read(); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	}
	reading.Wait()
	close(stop)
	setting.Wait()
}

// TestPolicySetters_ConcurrentWithPIN is the same for the settings that are
// read only when a PIN is set: every request without PIN proof ends in
// ErrPINRequired, whatever the settings are.
func TestPolicySetters_ConcurrentWithPIN(t *testing.T) {
	auth, _, _ := newResidentKeyAuth(t, false)
	require.NoError(t, registerPaths["CTAP2"](t, auth, map[string]bool{"rk": true}))
	require.NoError(t, auth.SetInitialPIN([]byte("123456")))
	makeCredential := residentKeyCBOR(t, map[string]bool{"rk": true}, nil)
	getAssertion, err := cbor.Marshal(map[int]any{
		getAssertionParamRPID:           "example.com",
		getAssertionParamClientDataHash: protectCDH(),
		getAssertionParamOptions:        map[string]bool{"uv": true},
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			auth.SetAlwaysUV(i%2 == 0)
			auth.SetRequireUserPresence(i%2 == 0)
			auth.SetEnableUserIntentCheck(i%2 == 0)
		}
	})
	for range 5 {
		_, err := auth.ProcessCBOR(CmdMakeCredential, makeCredential)
		require.ErrorIs(t, err, ErrPINRequired)
		_, err = auth.ProcessCBOR(CmdGetAssertion, getAssertion)
		require.ErrorIs(t, err, ErrPINRequired)
	}
	wg.Wait()
}

// TestPolicySetters_ConcurrentWithToken is the same for a registration with a
// valid PIN/UV token: only then does RequireUserPresence decide whether the
// user is asked. Each registration uses the token up, so each gets a new one.
//
// The first registration of each entry stores a credential. The others name a
// stored credential without a private key in their excludeList: they are refused
// only after the setting was read, and neither they nor the lookup take locked
// memory, so there can be enough of them to meet a change.
func TestPolicySetters_ConcurrentWithToken(t *testing.T) {
	auth, _, _ := newResidentKeyAuth(t, false)
	token := authzTestToken()
	param := pinUvAuthParamFor(token, protectCDH())
	options := map[string]bool{"rk": true}
	keyless := CredentialDescriptor{Type: "public-key", ID: []byte("credential without a key")}
	require.NoError(t, auth.storage.Store(&StoredCredential{CredentialID: keyless.ID, RPID: "example.com"}))
	registrations := map[string]func([]CredentialDescriptor) error{
		"CTAP2": func(exclude []CredentialDescriptor) error {
			var req map[int]any
			require.NoError(t, cbor.Unmarshal(residentKeyCBOR(t, options, param), &req))
			if len(exclude) > 0 {
				req[makeCredentialKeyExcludeList] = []map[string]any{{"type": exclude[0].Type, "id": exclude[0].ID}}
			}
			data, err := cbor.Marshal(req)
			require.NoError(t, err)
			_, err = auth.ProcessCBOR(CmdMakeCredential, data)
			return err
		},
		"Go API": func(exclude []CredentialDescriptor) error {
			_, err := auth.MakeCredential(protectCDH(), RelyingParty{ID: "example.com", Name: "Example"},
				protectUser(), protectParams(), &MakeCredentialOptions{
					ExcludeList:       exclude,
					Options:           options,
					PINUVAuthParam:    param,
					PINUVAuthProtocol: PINProtocol1,
				})
			return err
		},
	}

	stop := make(chan struct{})
	var setting sync.WaitGroup
	setting.Go(func() {
		for on := true; ; on = !on {
			select {
			case <-stop:
				return
			default:
				auth.SetRequireUserPresence(on)
			}
		}
	})
	for name, register := range registrations {
		var exclude []CredentialDescriptor
		var want error
		for range 500 {
			auth.mu.Lock()
			auth.pinState.protocol = livePinTokenGrant(bytes.Clone(token), PINPermissionMakeCredential)
			auth.mu.Unlock()
			if err := register(exclude); !errors.Is(err, want) {
				t.Errorf("%s: got %v, want %v", name, err, want)
			}
			exclude, want = []CredentialDescriptor{keyless}, ErrCredentialExcluded
			auth.mu.RLock()
			verified := auth.pinState.protocol.tokenUserVerified
			auth.mu.RUnlock()
			if verified {
				t.Errorf("%s: the registration did not use the token", name)
			}
		}
	}
	close(stop)
	setting.Wait()
}

// TestPolicyManager_ConcurrentSettingChange is for the race detector: the
// authenticator's policy manager signs and verifies while the setting changes.
func TestPolicyManager_ConcurrentSettingChange(t *testing.T) {
	provider, err := NewSoftwarePolicyProvider(make([]byte, 32))
	require.NoError(t, err)
	cfg := testPolicyConfig()
	cfg.Storage = NewMemoryStorage()
	cfg.UserPresenceHandler = NewAutoGrantHandler()
	cfg.EnableResidentKey = true
	cfg.PolicyIntegrityProvider = provider
	auth, err := NewAuthenticator(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = auth.Close() })

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			if err := auth.SetRequireResidentKey(i%2 == 0); err != nil {
				t.Error(err)
			}
		}
	})
	for range 2 {
		wg.Go(func() {
			state := NewAuthenticatorState()
			for range 100 {
				if err := auth.PolicyManager().Sign(state); err != nil {
					t.Error(err)
				}
				// The setting can change between the two calls.
				if _, err := auth.PolicyManager().Verify(state); err != nil && !errors.Is(err, ErrPolicyTampered) {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()

	state := NewAuthenticatorState()
	require.NoError(t, auth.PolicyManager().Sign(state))
	diag, err := auth.PolicyManager().Verify(state)
	require.NoError(t, err)
	require.True(t, diag.Valid)
}

func TestRequireResidentKey_ConfigKeys(t *testing.T) {
	var fromYAML, fromJSON Config
	require.NoError(t, yaml.Unmarshal([]byte("require-resident-key: true"), &fromYAML))
	require.True(t, fromYAML.RequireResidentKey)
	require.NoError(t, json.Unmarshal([]byte(`{"require_resident_key":true}`), &fromJSON))
	require.True(t, fromJSON.RequireResidentKey)
}

// TestPolicyManager_EditInPlaceAfterSigning proves that a signed policy does
// not share its lists with the configuration: a change of one element is a
// mismatch that names the field, with either constructor.
func TestPolicyManager_EditInPlaceAfterSigning(t *testing.T) {
	provider, err := NewSoftwarePolicyProvider(make([]byte, 32))
	require.NoError(t, err)
	managers := map[string]func(*testing.T, *Config) *PolicyManager{
		"NewPolicyManager": func(_ *testing.T, cfg *Config) *PolicyManager {
			return NewPolicyManager(cfg, provider)
		},
		"NewAuthenticator": func(t *testing.T, cfg *Config) *PolicyManager {
			cfg.Storage = NewMemoryStorage()
			cfg.UserPresenceHandler = NewAutoGrantHandler()
			cfg.PolicyIntegrityProvider = provider
			auth, err := NewAuthenticator(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = auth.Close() })
			return auth.PolicyManager()
		},
	}
	edits := map[string]func(*Config){
		"transports":          func(cfg *Config) { cfg.Transports[0] = "edited" },
		"supportedAlgorithms": func(cfg *Config) { cfg.SupportedAlgorithms[0]-- },
	}
	for name, newManager := range managers {
		for field, edit := range edits {
			t.Run(name+"/"+field, func(t *testing.T) {
				cfg := DefaultConfig()
				cfg.Transports = []string{"usb", "nfc"}
				manager := newManager(t, cfg)
				state := NewAuthenticatorState()
				require.NoError(t, manager.Sign(state))

				edit(cfg)

				diag, err := manager.Verify(state)
				require.ErrorIs(t, err, ErrPolicyTampered)
				require.Len(t, diag.Mismatches, 1)
				require.Equal(t, field, diag.Mismatches[0].Field)
			})
		}
	}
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
