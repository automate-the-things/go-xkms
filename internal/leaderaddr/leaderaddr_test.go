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

package leaderaddr_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/leaderaddr"
)

func TestBaseURL(t *testing.T) {
	for _, tt := range []struct{ name, base, addr, want string }{
		{"https", "https://follower:8443", "10.0.0.5:9443", "https://10.0.0.5:9443"},
		{"http", "http://follower:8080", "10.0.0.5:9443", "http://10.0.0.5:9443"},
		{"base path is the follower's own", "https://follower:8443/proxy", "leader:9443", "https://leader:9443"},
		{"IPv6", "https://follower:8443", "[::1]:9443", "https://[::1]:9443"},
		{"host name", "https://follower:8443", "xkms_1.node-2.example:443", "https://xkms_1.node-2.example:443"},
		{"highest port", "https://follower:8443", "leader:65535", "https://leader:65535"},
		{"URL", "https://follower:8443", "https://10.0.0.5:9443", ""},
		{"user info", "https://follower:8443", "user@leader:9443", ""},
		{"user info with password", "https://follower:8443", "[user:pw@leader]:9443", ""},
		{"path", "https://follower:8443", "leader:9443/x", ""},
		{"path in the host", "https://follower:8443", "leader/x:9443", ""},
		{"query", "https://follower:8443", "leader?x:9443", ""},
		{"fragment", "https://follower:8443", "leader#x:9443", ""},
		{"backslash", "https://follower:8443", `leader\x:9443`, ""},
		{"white space", "https://follower:8443", "lea der:9443", ""},
		{"trailing white space", "https://follower:8443", "leader:9443 ", ""},
		{"control character", "https://follower:8443", "leader\x00:9443", ""},
		{"line break", "https://follower:8443", "leader\r\n:9443", ""},
		{"percent sign", "https://follower:8443", "leader%2e:9443", ""},
		{"IPv6 zone", "https://follower:8443", "[fe80::1%eth0]:9443", ""},
		{"IPv6 without brackets", "https://follower:8443", "::1:9443", ""},
		{"name in brackets", "https://follower:8443", "[leader]:9443", ""},
		{"absolute name", "https://follower:8443", "leader.example.:8443", "https://leader.example.:8443"},
		{"absolute name of one label", "https://follower:8443", "leader.:8443", "https://leader.:8443"},
		{"only a dot", "https://follower:8443", ".:8443", ""},
		{"two final dots", "https://follower:8443", "leader..:8443", ""},
		{"first dot", "https://follower:8443", ".leader:8443", ""},
		{"empty label", "https://follower:8443", "leader..example:9443", ""},
		{"port zero", "https://follower:8443", "leader:0", ""},
		{"port too high", "https://follower:8443", "leader:65536", ""},
		{"signed port", "https://follower:8443", "leader:+443", ""},
		{"service name as port", "https://follower:8443", "leader:https", ""},
		{"no port", "https://follower:8443", "10.0.0.5", ""},
		{"empty port", "https://follower:8443", "10.0.0.5:", ""},
		{"empty host", "https://follower:8443", ":9443", ""},
		{"base is no URL", "://", "10.0.0.5:9443", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := leaderaddr.BaseURL(tt.base, tt.addr)
			require.Equal(t, tt.want, got)
			if tt.want == "" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestFromResponse(t *testing.T) {
	const leader = "10.0.0.5:9443"
	for _, tt := range []struct {
		name, base, answered string
		status               int
		want                 string
	}{
		{"same origin", "https://follower:8443/proxy", "https://follower:8443/other", http.StatusMisdirectedRequest, leader},
		{"default https port", "https://Follower", "https://follower:443/", http.StatusMisdirectedRequest, leader},
		{"default http port", "http://follower:80", "HTTP://follower/", http.StatusMisdirectedRequest, leader},
		{"other host", "https://follower:8443", "https://elsewhere:8443/", http.StatusMisdirectedRequest, ""},
		{"other port", "https://follower:8443", "https://follower:9443/", http.StatusMisdirectedRequest, ""},
		{"other scheme", "https://follower:8443", "http://follower:8443/", http.StatusMisdirectedRequest, ""},
		{"host in another case", "https://FOLLOWER.example", "https://follower.EXAMPLE/", http.StatusMisdirectedRequest, leader},
		{"letter that lower case turns into i", "https://api.example", "https://ap\u0130.example/", http.StatusMisdirectedRequest, ""},
		{"international name in both forms", "https://b\u00fccher.example", "https://xn--bcher-kva.example/", http.StatusMisdirectedRequest, leader},
		{"international name in another case", "https://b\u00fccher.example", "https://B\u00dcCHER.example/", http.StatusMisdirectedRequest, leader},
		{"name that cannot be resolved", "https://a\u2260b\u200d.example", "https://a\u2260b\u200d.example/", http.StatusMisdirectedRequest, ""},
		{"answer from a name that cannot be resolved", "https://follower", "https://a\u2260b\u200d.example/", http.StatusMisdirectedRequest, ""},
		{"IPv6 in another form", "https://[2001:DB8::1]:8443", "https://[2001:db8:0::1]:8443/", http.StatusMisdirectedRequest, leader},
		{"same IPv6 zone", "https://[FE80::1%25Eth0]:8443", "https://[fe80::1%25Eth0]:8443/", http.StatusMisdirectedRequest, leader},
		{"IPv6 zone in another case", "https://[fe80::1%25Eth0]:8443", "https://[fe80::1%25eth0]:8443/", http.StatusMisdirectedRequest, ""},
		{"other status", "https://follower:8443", "https://follower:8443/", http.StatusConflict, ""},
		{"base is no URL", "://", "https://follower:8443/", http.StatusMisdirectedRequest, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			answered, err := url.Parse(tt.answered)
			require.NoError(t, err)
			require.Equal(t, tt.want, leaderaddr.FromResponse(tt.base, &http.Response{
				StatusCode: tt.status,
				Header:     http.Header{http.CanonicalHeaderKey(leaderaddr.Header): {leader}},
				Request:    &http.Request{URL: answered},
			}))
		})
	}
}
