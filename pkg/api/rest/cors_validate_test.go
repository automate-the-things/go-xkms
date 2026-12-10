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

package rest

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestCORSOptionsValidate pins #2331: the allowed-origin list refuses the
// wildcard and every entry that is not a bare scheme://host[:port] origin.
func TestCORSOptionsValidate(t *testing.T) {
	var nilOpts *CORSOptions
	require.NoError(t, nilOpts.Validate())
	require.NoError(t, (&CORSOptions{}).Validate())
	require.NoError(t, (&CORSOptions{AllowedOrigins: []string{}}).Validate())

	for _, origin := range []string{
		"https://app.example",
		"http://localhost:8080",
		"https://[::1]:8443",
		"https://[::ffff:c000:201]",
		"https://[::ffff:c000:201]:8443",
		// Scheme and host are case-insensitive: allowsOrigin matches the
		// browser's lowercase Origin with strings.EqualFold.
		"https://APP.example",
		"HTTPS://App.Example:8443",
		"https://[::FFFF:C000:201]",
	} {
		t.Run("valid "+origin, func(t *testing.T) {
			require.NoError(t, (&CORSOptions{AllowedOrigins: []string{origin}}).Validate())
		})
	}

	for _, origin := range []string{
		"*",
		"https://*.example",
		"app.example",
		"ftp://app.example",
		"https://app.example/",
		"https://app.example/ui",
		"https://app.example?x=1",
		"https://app.example#f",
		"https://user@app.example",
		"https://",
		"https://app.example:0",
		"https://app.example:99999",
		"https://app.example:",
		"https://[::1]:",
		"https://[not-an-ip]",
		"https://[1.2.3.4]",
		"https://[192.0.2.1]",
		"https://[fe80::1%25eth0]",
		"https://[]",
		"https://::1",
		"https://::1:8443",
		"http://fe80::1",
		"",
	} {
		t.Run("refused "+origin, func(t *testing.T) {
			err := (&CORSOptions{AllowedOrigins: []string{"https://ok.example", origin}}).Validate()
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidCORSOrigin)
			require.Contains(t, err.Error(), `"`+origin+`"`)
		})
	}
}

func TestCORSOptionsValidate_HostSyntax(t *testing.T) {
	for _, origin := range []string{
		"https://192.0.2.1",
		"https://192.0.2.1:8443",
		"https://my_host.example",
		"https://xn--bcher-kva.example",
		"https://app-1.example.",
	} {
		t.Run("valid "+origin, func(t *testing.T) {
			require.NoError(t, (&CORSOptions{AllowedOrigins: []string{origin}}).Validate())
		})
	}

	for _, origin := range []string{
		"https://bad<host>.example",
		"https://bad>host.example",
		"https://bad\"host.example",
		"https://bad{host}.example",
		"https://bad|host.example",
		"https://bad^host.example",
		"https://bad`host.example",
		"https://bad'host.example",
		"https://bad!host.example",
		"https://bad$host.example",
		"https://bad&host.example",
		"https://bad(host).example",
		"https://bad+host.example",
		"https://bad,host.example",
		"https://bad;host.example",
		"https://bad=host.example",
		"https://bad~host.example",
		"https://bad%20host.example",
		"https://bücher.example",
		"https://bad..example",
		"https://.example",
	} {
		t.Run("refused "+origin, func(t *testing.T) {
			err := (&CORSOptions{AllowedOrigins: []string{"https://ok.example", origin}}).Validate()
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidCORSOrigin)
		})
	}
}

// A host whose last label is a number is an IPv4 address to a browser's
// URL parser (WHATWG "ends in a number"): it either fails to parse or is
// re-serialised as dotted decimal, so only canonical dotted-decimal IPv4
// can match the Origin a browser sends.
func TestCORSOptionsValidate_NumericHost(t *testing.T) {
	for _, origin := range []string{
		"https://192.0.2.1",
		"https://0.0.0.0",
		"https://255.255.255.255:8443",
		"https://1.example",
		"https://app.1x",
	} {
		t.Run("valid "+origin, func(t *testing.T) {
			require.NoError(t, (&CORSOptions{AllowedOrigins: []string{origin}}).Validate())
		})
	}

	for _, origin := range []string{
		"https://256.1.1.1",
		"https://999.999.999.999",
		"https://1.1.1.256:8443",
		"https://1.2.3",
		"https://127.1",
		"https://4294967295",
		"https://1.2.3.4.5",
		"https://010.0.0.1",
		"https://0x7f.0.0.1",
		"https://127.0.0.0x1",
		"https://app.example.0x",
		"https://app.123",
		"https://1.2.3.4.",
	} {
		t.Run("refused "+origin, func(t *testing.T) {
			err := (&CORSOptions{AllowedOrigins: []string{"https://ok.example", origin}}).Validate()
			require.Error(t, err)
			require.ErrorIs(t, err, ErrInvalidCORSOrigin)
			require.Contains(t, err.Error(), "IPv4")
		})
	}
}

// TestNewServer_RefusesWildcardCORS pins #2331: NewServer refuses "*".
func TestNewServer_RefusesWildcardCORS(t *testing.T) {
	cfg := &Config{
		Authenticator: auth.NewNoOpAuthenticator(),
		Backends: map[string]xkms.Backend{
			"test": newMockKeyStore(),
		},
		Logger: testLogger(),
		CORS:   &CORSOptions{AllowedOrigins: []string{"*"}},
	}

	server, err := NewServer(cfg)
	require.Error(t, err)
	require.Nil(t, server)
	require.True(t, errors.Is(err, ErrInvalidCORSOrigin))
	require.True(t, strings.Contains(err.Error(), `"*"`))
}
