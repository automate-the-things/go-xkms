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

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

var errCryptoPolicyStore = errors.New("crypto policy store unavailable")

// mockCryptoPolicyClient records the last crypto-policy request of each verb.
type mockCryptoPolicyClient struct {
	mockBackendsClient

	fail   bool
	reply  *client.CryptoPolicy
	calls  int
	getReq *client.CryptoPolicyRequest
	setReq *client.CryptoPolicySetRequest
}

func (m *mockCryptoPolicyClient) CryptoPolicyGet(_ context.Context, req *client.CryptoPolicyRequest) (*client.CryptoPolicy, error) {
	m.calls++
	m.getReq = req
	if m.fail {
		return nil, errCryptoPolicyStore
	}
	if m.reply != nil {
		return m.reply, nil
	}
	return &client.CryptoPolicy{Scope: req.Scope, Tenant: "acme", Revision: 3, Policy: &client.CryptoPolicyDocument{
		Uses: []client.CryptoPolicyUse{{Use: "measurement-log-digest", Allowed: []string{"SHA-384", "SHA-512"}}},
	}}, nil
}

func (m *mockCryptoPolicyClient) CryptoPolicySet(_ context.Context, req *client.CryptoPolicySetRequest) (*client.CryptoPolicy, error) {
	m.calls++
	m.setReq = req
	if m.fail {
		return nil, errCryptoPolicyStore
	}
	return &client.CryptoPolicy{Scope: req.Scope, Revision: req.Revision + 1, Policy: req.Policy}, nil
}

// writeCryptoPolicyFile writes doc as JSON and returns its path.
func writeCryptoPolicyFile(t *testing.T, doc any) string {
	t.Helper()
	data, err := json.Marshal(doc)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func TestCryptoPolicyCmds_Registered(t *testing.T) {
	assert.True(t, hasSubcommand(rootCmd, cryptoPolicyCmd), "crypto-policy is on the root command")
	for _, verb := range []*cobra.Command{cryptoPolicyGetCmd, cryptoPolicySetCmd} {
		assert.True(t, hasSubcommand(cryptoPolicyCmd, verb), verb.Name())
	}
}

func TestCryptoPolicyGetCmd(t *testing.T) {
	mock := &mockCryptoPolicyClient{}
	out, _, code := runEndorsementCmd(t, mock, cryptoPolicyGetCmd, "text", nil, map[string]string{"scope": "operator"})
	assert.Equal(t, -1, code)
	assert.Equal(t, &client.CryptoPolicyRequest{Scope: "operator"}, mock.getReq)
	assert.Contains(t, out, "revision 3")
	assert.Contains(t, out, "measurement-log-digest")
	assert.Contains(t, out, "SHA-384, SHA-512")

	mock = &mockCryptoPolicyClient{}
	out, _, code = runEndorsementCmd(t, mock, cryptoPolicyGetCmd, "json", nil, map[string]string{"tenant": "acme"})
	assert.Equal(t, -1, code)
	assert.Equal(t, &client.CryptoPolicyRequest{Scope: "tenant", Tenant: "acme"}, mock.getReq, "the scope defaults to tenant")
	var got client.CryptoPolicy
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Equal(t, uint64(3), got.Revision)
}

// TestCryptoPolicyGetCmd_EscapesServerText proves every string the server
// sends, the scope included, reaches the terminal with its control
// characters escaped: a server cannot inject a terminal escape sequence.
func TestCryptoPolicyGetCmd_EscapesServerText(t *testing.T) {
	const esc = "\x1b[2J\x1b]0;owned\a"
	mock := &mockCryptoPolicyClient{reply: &client.CryptoPolicy{
		Scope: "operator" + esc, Tenant: "acme" + esc, Revision: 1,
		Policy: &client.CryptoPolicyDocument{Uses: []client.CryptoPolicyUse{
			{Use: "measurement-log-digest" + esc, Allowed: []string{"SHA-512" + esc},
				RequiredClass: "classical" + esc, Class: "classical" + esc, Default: "SHA-512" + esc},
		}, DefaultClass: "hybrid" + esc},
	}}
	out, _, code := runEndorsementCmd(t, mock, cryptoPolicyGetCmd, "text", nil, map[string]string{"scope": "operator"})
	assert.Equal(t, -1, code)
	assert.Contains(t, out, "crypto policy")
	assert.NotContains(t, out, "\x1b", "no raw escape byte reaches the terminal")
	assert.NotContains(t, out, "\a", "no raw bell byte reaches the terminal")
}

func TestCryptoPolicySetCmd(t *testing.T) {
	doc := client.CryptoPolicyDocument{Uses: []client.CryptoPolicyUse{{Use: "measurement-log-digest", Allowed: []string{"SHA-512"}}}}
	path := writeCryptoPolicyFile(t, doc)

	mock := &mockCryptoPolicyClient{}
	out, _, code := runEndorsementCmd(t, mock, cryptoPolicySetCmd, "text", nil,
		map[string]string{"scope": "operator", "revision": "2", "file": path})
	assert.Equal(t, -1, code)
	assert.Equal(t, &client.CryptoPolicySetRequest{Scope: "operator", Revision: 2, Policy: &doc}, mock.setReq)
	assert.Contains(t, out, "revision 3")
}

// TestCryptoPolicySetCmd_FileAndTenant proves what the policy file and
// --tenant send: every field of the file, the tenant named, {} as a policy
// with no limits, and nothing at all for a file with an unknown field.
func TestCryptoPolicySetCmd_FileAndTenant(t *testing.T) {
	t.Run("the class fields and the tenant are sent and shown", func(t *testing.T) {
		mock := &mockCryptoPolicyClient{}
		out, _, code := runEndorsementCmd(t, mock, cryptoPolicySetCmd, "text", nil, map[string]string{
			"scope": "tenant", "tenant": "acme", "revision": "4",
			"file": writeRawCryptoPolicyFile(t, `{"default_class":"hybrid","uses":[{"use":"key-service-signature",`+
				`"required_class":"classical","class":"classical","default":"ECDSA-SHA384"}]}`),
		})
		assert.Equal(t, -1, code)
		assert.Equal(t, &client.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Revision: 4, Policy: &client.CryptoPolicyDocument{
			DefaultClass: "hybrid",
			Uses: []client.CryptoPolicyUse{{Use: "key-service-signature", RequiredClass: "classical",
				Class: "classical", Default: "ECDSA-SHA384"}},
		}}, mock.setReq)
		assert.Contains(t, out, "  default class hybrid")
		assert.Contains(t, out, "key-service-signature: required class classical class classical default ECDSA-SHA384")
	})

	t.Run("an empty document is a policy with no limits", func(t *testing.T) {
		mock := &mockCryptoPolicyClient{}
		out, _, code := runEndorsementCmd(t, mock, cryptoPolicySetCmd, "text", nil,
			map[string]string{"scope": "tenant", "tenant": "acme", "file": writeRawCryptoPolicyFile(t, `{}`)})
		assert.Equal(t, -1, code)
		assert.Equal(t, &client.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Policy: &client.CryptoPolicyDocument{}}, mock.setReq)
		assert.Contains(t, out, "no limits")
	})

	for name, file := range map[string]string{
		"unknown document field": `{"defaultclass":"classical"}`,
		"unknown use field":      `{"uses":[{"use":"key-service-signature","not_a_field":"classical"}]}`,
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			mock := &mockCryptoPolicyClient{}
			_, stderr, code := runEndorsementCmd(t, mock, cryptoPolicySetCmd, "text", nil,
				map[string]string{"scope": "tenant", "tenant": "acme", "file": writeRawCryptoPolicyFile(t, file)})
			assert.NotEqual(t, -1, code)
			assert.Contains(t, stderr, "unknown field")
			assert.Zero(t, mock.calls, "nothing is sent")
		})
	}
}

func TestCryptoPolicyCmds_RefuseBadFlagsBeforeAnyCall(t *testing.T) {
	tests := map[string]map[string]string{
		"no file":       {"scope": "tenant"},
		"missing file":  {"file": filepath.Join(t.TempDir(), "absent.json")},
		"not JSON":      {"file": writeCryptoPolicyFile(t, "not a policy")},
		"unknown scope": {"scope": "bogus", "file": writeCryptoPolicyFile(t, client.CryptoPolicyDocument{})},
		// A null document would otherwise be sent as an empty one, clearing
		// every limit.
		"null document":  {"file": writeRawCryptoPolicyFile(t, "null")},
		"trailing input": {"file": writeRawCryptoPolicyFile(t, `{"uses":[]} {"uses":[]}`)},
	}
	for name, flags := range tests {
		t.Run(name, func(t *testing.T) {
			mock := &mockCryptoPolicyClient{}
			_, _, code := runEndorsementCmd(t, mock, cryptoPolicySetCmd, "text", nil, flags)
			assert.NotEqual(t, -1, code)
			assert.Zero(t, mock.calls)
		})
	}
	mock := &mockCryptoPolicyClient{}
	_, _, code := runEndorsementCmd(t, mock, cryptoPolicyGetCmd, "text", nil, map[string]string{"scope": "bogus"})
	assert.NotEqual(t, -1, code)
	assert.Zero(t, mock.calls)
}

// writeRawCryptoPolicyFile writes text, as is, to a policy file.
func writeRawCryptoPolicyFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	return path
}

func TestCryptoPolicyCmds_ReportServiceErrors(t *testing.T) {
	mock := &mockCryptoPolicyClient{fail: true}
	_, stderr, code := runEndorsementCmd(t, mock, cryptoPolicyGetCmd, "text", nil, nil)
	assert.NotEqual(t, -1, code)
	assert.Contains(t, stderr, ErrGetCryptoPolicyFailed.Error())

	mock = &mockCryptoPolicyClient{fail: true}
	_, stderr, code = runEndorsementCmd(t, mock, cryptoPolicySetCmd, "text", nil,
		map[string]string{"file": writeCryptoPolicyFile(t, client.CryptoPolicyDocument{})})
	assert.NotEqual(t, -1, code)
	assert.Contains(t, stderr, ErrSetCryptoPolicyFailed.Error())
}
