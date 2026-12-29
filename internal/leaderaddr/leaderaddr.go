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
	"net/url"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Header is the response header of a 421 answer that names the leader's API
// address. It is absent when a repeat at the leader cannot succeed.
const Header = "X-XKMS-Leader-API-Address"

// BaseURL returns the base URL of the leader at addr, a bare "host:port", with
// the scheme of base, the URL the refused request was sent to. An address that
// is not a bare host:port is an error: a request with credentials is not sent
// to a guessed target.
func BaseURL(base, addr string) (string, error) {
	if strings.Contains(addr, "://") {
		return "", &errs.Message{Msg: "must be a bare host:port, not a URL"}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if host == "" || port == "" {
		return "", &errs.Message{Msg: "host and port must both be present"}
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + addr, nil
}
