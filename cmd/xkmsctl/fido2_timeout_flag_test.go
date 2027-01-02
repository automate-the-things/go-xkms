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

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/fido2"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/virtualdevice"
	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

// untouchedKey is a virtual security key nobody touches: it answers channel
// setup and getInfo, and leaves a registration or an assertion unanswered
// until the host cancels it.
type untouchedKey struct {
	fido2.HIDDevice

	waiting   bool
	cancelled chan []byte
	closeOnce sync.Once
	closed    chan struct{}
}

func (k *untouchedKey) Write(p []byte) (int, error) {
	if k.waiting {
		if p[4] == fido2.CTAPHID_CANCEL {
			answer := make([]byte, fido2.HIDPacketSize)
			copy(answer, p[:fido2.CIDSize])
			answer[4], answer[6], answer[7] = fido2.CTAPHID_CBOR, 1, fido2.StatusKeepaliveCancel
			k.cancelled <- answer
		}
		return len(p), nil
	}
	if p[4] == fido2.CTAPHID_CBOR && (p[7] == fido2.CmdMakeCredential || p[7] == fido2.CmdGetAssertion) {
		k.waiting = true
		return len(p), nil
	}
	return k.HIDDevice.Write(p)
}

func (k *untouchedKey) Read(p []byte) (int, error) {
	if k.waiting {
		select {
		case answer := <-k.cancelled:
			return copy(p, answer), nil
		case <-k.closed:
			return 0, io.EOF
		}
	}
	return k.HIDDevice.Read(p)
}

func (k *untouchedKey) Close() error {
	k.closeOnce.Do(func() { close(k.closed) })
	return k.HIDDevice.Close()
}

// untouchedKeyEnumerator opens the virtual key it finds as an untouchedKey.
type untouchedKeyEnumerator struct {
	*virtualdevice.NativeVirtualDeviceEnumerator
}

func (e untouchedKeyEnumerator) Open(path string) (fido2.HIDDevice, error) {
	device, err := e.NativeVirtualDeviceEnumerator.Open(path)
	if err != nil {
		return nil, err
	}
	return &untouchedKey{HIDDevice: device, cancelled: make(chan []byte, 1), closed: make(chan struct{})}, nil
}

// serverTimeoutMember is the ceremony timeout xkmsd puts in its options.
const serverTimeoutMember = `"timeout":60000,`

// withServerTimeout adds serverTimeoutMember to wrapped WebAuthn options.
func withServerTimeout(optionsJSON string) string {
	return strings.Replace(optionsJSON, `{"publicKey":{`, `{"publicKey":{`+serverTimeoutMember, 1)
}

// beginLoginClient begins a login ceremony with the given options.
type beginLoginClient struct {
	mockUserClient
	optionsJSON string
}

func (c *beginLoginClient) BeginAuthentication(context.Context, *client.BeginAuthenticationRequest) (*client.BeginAuthenticationResponse, error) {
	return &client.BeginAuthenticationResponse{SessionID: "session-1", OptionsJSON: c.optionsJSON}, nil
}

// TestUserCeremonyCmds_TimeoutFlagSetsTheWait proves --timeout decides how
// long `user login` and `user invite redeem` wait for a touch, below and
// above the 60 seconds the server's options name. The clock is synctest's, so
// the waits are exact and take no real time.
func TestUserCeremonyCmds_TimeoutFlagSetsTheWait(t *testing.T) {
	origin := verbFlag{originFlag, "https://" + testRPID}
	commands := map[string]func(t *testing.T, cfg *Config, timeout verbFlag) (int, string){
		"login": func(t *testing.T, cfg *Config, timeout verbFlag) (int, string) {
			mock := &beginLoginClient{optionsJSON: withServerTimeout(string(loginAssertionOptionsJSON([]byte("credential-1"), false)))}
			cfg.ClientFactory = func(*Config) (client.Client, error) { return mock, nil }
			_, code, stderr := runVerb(t, cfg, userLoginCmd, []string{"alice@example.com"}, origin, timeout)
			return code, stderr
		},
		"invite redeem": func(t *testing.T, cfg *Config, timeout verbFlag) (int, string) {
			mock := &mockInviteCeremonyClient{
				mockUserInviteClient: mockUserInviteClient{getInviteResp: &client.GetInviteResponse{Email: "alice@example.com"}},
				beginResp:            &client.BeginInviteRegistrationResponse{SessionID: "session-1", OptionsJSON: withServerTimeout(validRegistrationOptionsJSON())},
			}
			cfg.ClientFactory = func(*Config) (client.Client, error) { return mock, nil }
			_, code, stderr := runRedeem(t, cfg, origin, timeout)
			return code, stderr
		},
	}
	for name, run := range commands {
		for _, timeout := range []time.Duration{200 * time.Millisecond, 90 * time.Second} {
			t.Run(name+"/"+timeout.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					device, err := virtualdevice.NewNativeVirtualDevice(nil)
					require.NoError(t, err)
					defer func() { assert.NoError(t, device.Close()) }()
					enumerator := virtualdevice.NewNativeVirtualDeviceEnumerator()
					require.NoError(t, enumerator.RegisterDevice(device))

					start := time.Now()
					code, stderr := run(t, &Config{OutputFormat: "text", HIDEnumerator: untouchedKeyEnumerator{enumerator}},
						verbFlag{"timeout", timeout.String()})

					assert.Equal(t, timeout, time.Since(start))
					assert.Equal(t, 1, code)
					assert.Contains(t, stderr, fido2.ErrOperationTimeout.Error())
				})
			})
		}
	}
}

// TestFIDO2Cmds_TimeoutFlagReachesTheHandlerConfig proves `fido2 register`
// and `fido2 authenticate` build their handler with the --timeout value, so
// it bounds channel setup as well as the touch.
func TestFIDO2Cmds_TimeoutFlagReachesTheHandlerConfig(t *testing.T) {
	const timeout = 1234 * time.Millisecond
	encoded := base64.StdEncoding.EncodeToString([]byte("credential-or-salt"))
	commands := map[string]func(t *testing.T, out io.Writer){
		"register": func(t *testing.T, out io.Writer) {
			resetVerbFlags(t, fido2RegisterCmd)
			defer resetVerbFlags(t, fido2RegisterCmd)
			require.NoError(t, fido2RegisterCmd.Flags().Set("timeout", timeout.String()))
			runFIDO2RegisterWithWriter(fido2RegisterCmd, []string{"alice"}, out)
		},
		"authenticate": func(t *testing.T, out io.Writer) {
			resetVerbFlags(t, fido2AuthenticateCmd)
			defer resetVerbFlags(t, fido2AuthenticateCmd)
			require.NoError(t, fido2AuthenticateCmd.Flags().Set("timeout", timeout.String()))
			require.NoError(t, fido2AuthenticateCmd.Flags().Set("credential-id", encoded))
			require.NoError(t, fido2AuthenticateCmd.Flags().Set("salt", encoded))
			runFIDO2AuthenticateWithWriter(fido2AuthenticateCmd, nil, out)
		},
	}
	for name, run := range commands {
		t.Run(name, func(t *testing.T) {
			defer testSetupFIDO2(t)()
			var got *fido2.Config
			fido2HandlerFactory = func(config *fido2.Config) (fido2.Handler, error) {
				got = config
				return &mockFIDO2Handler{enrollResult: &fido2.EnrollmentResult{}, derivedKey: []byte("key")}, nil
			}

			run(t, &bytes.Buffer{})

			require.NotNil(t, got, "the command must build a handler")
			assert.Equal(t, timeout, got.Timeout)
		})
	}
}

func TestWithoutServerTimeout(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"wrapped", `{"publicKey":{"challenge":"YQ","timeout":60000,"rpId":"a"},"mediation":"x"}`, `{"publicKey":{"challenge":"YQ","rpId":"a"},"mediation":"x"}`},
		{"bare", `{"challenge":"YQ","timeout":60000}`, `{"challenge":"YQ"}`},
		{"no timeout", `{"publicKey":{"challenge":"YQ"}}`, `{"publicKey":{"challenge":"YQ"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := withoutServerTimeout([]byte(tc.in))
			require.NoError(t, err)
			assert.JSONEq(t, tc.want, string(got))
		})
	}
	for _, malformed := range []string{``, `[`, `{"publicKey":7}`} {
		got, err := withoutServerTimeout([]byte(malformed))
		require.Error(t, err, malformed)
		assert.Nil(t, got)
	}
}

// TestWithoutServerTimeout_MatchesTheDecoder proves no spelling and no
// repetition of the timeout reaches the ceremony through the decoder behind
// the filter, and that every other member keeps its bytes and its place.
func TestWithoutServerTimeout_MatchesTheDecoder(t *testing.T) {
	const members = `"challenge":"Y2hhbGxlbmdl","rp":{"id":"kms.example.com","name":"a<b"},"user":{"id":"dXNlcg","timeout":1},"RP":{"name":"c"}`
	cases := []struct{ name, in, want string }{
		{"Timeout", `{"publicKey":{"Timeout":7,` + members + `}}`, `{"publicKey":{` + members + `}}`},
		{"TIMEOUT", `{"publicKey":{` + members + `,"TIMEOUT":7}}`, `{"publicKey":{` + members + `}}`},
		{"escaped name", `{"publicKey":{` + members + `,"\u0074imeout":7}}`, `{"publicKey":{` + members + `}}`},
		{"PublicKey", `{"PublicKey":{"timeout":7,` + members + `}}`, `{"PublicKey":{` + members + `}}`},
		{"Kelvin sign", `{"publicKey":{"timeout":7,` + members + `}}`, `{"publicKey":{` + members + `}}`},
		{"bare", `{` + members + `,"TimeOut":7}`, `{` + members + `}`},
		{"both levels", `{"Timeout":5,"PUBLICKEY":{"tIMEOUT":7,` + members + `},"timeout":6}`, `{"PUBLICKEY":{` + members + `}}`},
		{
			"repeated",
			`{"publicKey":{"timeout":1,` + members + `,"timeout":2,"Timeout":3},"publicKey":{"timeout":4},"PublicKey":{"Timeout":5}}`,
			`{"publicKey":{` + members + `},"publicKey":{},"PublicKey":{}}`,
		},
		{"null wrapper", `{"publicKey":null,"timeout":7,` + members + `}`, `{"publicKey":null,` + members + `}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unfiltered, err := fido2.ParseWebAuthnRegistrationOptions([]byte(tc.in), "https://kms.example.com")
			require.NoError(t, err)
			require.NotZero(t, unfiltered.Timeout, "the decoder must take this spelling")

			got, err := withoutServerTimeout([]byte(tc.in))
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))

			filtered, err := fido2.ParseWebAuthnRegistrationOptions(got, "https://kms.example.com")
			require.NoError(t, err)
			unfiltered.Timeout = 0
			assert.Equal(t, unfiltered, filtered)
		})
	}
}

// TestWithoutServerTimeout_LooksNoDeeperThanOneWrapper proves the filter
// leaves everything below one publicKey object as the server sent it, so its
// work does not grow with the nesting.
func TestWithoutServerTimeout_LooksNoDeeperThanOneWrapper(t *testing.T) {
	const levels = 4000
	deeper := strings.Repeat(`{"timeout":1, "publicKey":`, levels) + `{}` + strings.Repeat(`}`, levels)

	got, err := withoutServerTimeout([]byte(`{"timeout":1,"publicKey":{"timeout":1,"publicKey":` + deeper + `}}`))

	require.NoError(t, err)
	assert.True(t, string(got) == `{"publicKey":{"publicKey":`+deeper+`}}`, "the nested objects must be untouched")
}
