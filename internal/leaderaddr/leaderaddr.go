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

// Package leaderaddr turns the leader address a Raft follower names in its 421
// answer into the base URL at which an HTTP client repeats the request. The
// clients of this module and of sdk/go share it, so they refuse the same
// addresses.
package leaderaddr

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Header is the response header of a 421 answer that names the leader's API
// address. It is absent when a repeat at the leader cannot succeed.
const Header = "X-XKMS-Leader-API-Address"

// BaseURL returns the base URL of the leader at addr with the scheme of base,
// the URL the refused request was sent to. addr is a host name or an IP literal,
// IPv6 in brackets and without a zone, and a decimal port from 1 to 65535.
// Anything else is an error: a request with credentials is not sent to a
// guessed target.
func BaseURL(base, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if !validHost(host) {
		return "", &errs.Message{Msg: "the host must be a bare host name or IP address"}
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", &errs.Message{Msg: "the port must be a number from 1 to 65535"}
	}
	// SplitHostPort also takes brackets around a name.
	hostPort := net.JoinHostPort(host, strconv.FormatUint(number, 10))
	if hostPort != addr {
		return "", &errs.Message{Msg: "must be a bare host:port"}
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	return (&url.URL{Scheme: u.Scheme, Host: hostPort}).String(), nil
}

// validHost reports whether host is an IP address without a zone or a host
// name. A name may hold an underscore, as container names do.
func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	// One final dot marks an absolute name; the name before it must not be empty,
	// and the loop refuses it if it is.
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if label == "" || strings.Trim(label, nameChars) != "" {
			return false
		}
	}
	return true
}

// nameChars are the characters of a host name label.
const nameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

// FromResponse returns the leader address resp names, or "" when it is no 421
// answer or names none. An answer that an HTTP redirect fetched from another
// origin than base names none either: that server was not chosen by the caller,
// and may not decide where the caller's credentials go.
func FromResponse(base string, resp *http.Response) string {
	if resp.StatusCode != http.StatusMisdirectedRequest || resp.Request == nil {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	want, ok := origin(u)
	if !ok {
		return ""
	}
	if got, ok := origin(resp.Request.URL); !ok || got != want {
		return ""
	}
	return resp.Header.Get(Header)
}

// origin returns the scheme, host and port of u in one comparable form, and
// false when u has a host that no HTTP client can resolve.
func origin(u *url.URL) (string, bool) {
	host, ok := comparableHost(u.Hostname())
	if !ok {
		return "", false
	}
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// comparableHost returns the form of host in which equal strings name the same
// server. A name becomes what net/http looks up: a non-ASCII one is converted
// as an internationalized domain name, because a plain change to lower case
// turns some non-ASCII letters into ASCII ones and so one name into another. An
// IP address keeps the case of its zone, which names a network interface.
func comparableHost(host string) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), true
	}
	if strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return "", false
		}
		host = ascii
	}
	return strings.ToLower(host), true
}
