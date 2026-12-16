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
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Validate checks every AllowedOrigins entry (#2331). An entry must be a
// bare origin: scheme http or https, a non-empty host without "*", an
// optional port in 1-65535, and no user info, path (not even "/"), query or
// fragment. The wildcard "*" is refused: the CORS policy covers routes that
// carry WebAuthn ceremonies and credentials. Nil options and an empty list
// are valid (CORS disabled). Errors wrap ErrInvalidCORSOrigin and name the
// entry.
func (o *CORSOptions) Validate() error {
	if o == nil {
		return nil
	}
	for _, origin := range o.AllowedOrigins {
		if err := validateCORSOrigin(origin); err != nil {
			return err
		}
	}
	return nil
}

func validateCORSOrigin(origin string) error {
	refuse := func(reason string) error {
		return fmt.Errorf("%w %q: %s", ErrInvalidCORSOrigin, origin, reason)
	}
	if origin == "*" {
		return refuse("no wildcard origin is allowed on routes that carry WebAuthn or credentials; list each origin")
	}
	if origin == "" {
		return refuse("empty origin")
	}
	u, err := url.Parse(origin)
	if err != nil {
		return refuse("not a URL: " + err.Error())
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return refuse("scheme must be http or https")
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return refuse("host is required (scheme://host[:port])")
	}
	if strings.Contains(u.Host, "*") {
		return refuse("no wildcard is allowed in the host")
	}
	if u.User != nil {
		return refuse("user info is not allowed")
	}
	if u.Path != "" || u.RawPath != "" {
		return refuse("path is not allowed (not even \"/\")")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return refuse("query is not allowed")
	}
	if u.Fragment != "" || strings.Contains(origin, "#") {
		return refuse("fragment is not allowed")
	}
	switch {
	case strings.HasPrefix(u.Host, "["):
		// A bracketed host is an IPv6 literal: url.Parse does not check it.
		// Browsers send no zone and no dotted IPv4 in brackets, but do send
		// IPv4-mapped IPv6 literals such as [::ffff:c000:201].
		h := u.Hostname()
		if net.ParseIP(h) == nil || !strings.Contains(h, ":") || strings.Contains(u.Host, "%") {
			return refuse("bracketed host must be an IPv6 literal")
		}
	case strings.Contains(u.Hostname(), ":"):
		// An IPv6 literal must be bracketed; do not rely on url.Parse
		// (or its GODEBUG settings) to refuse scheme://::1.
		return refuse("IPv6 host must be bracketed (scheme://[addr][:port])")
	case hostEndsInNumber(u.Hostname()):
		// A browser parses such a host as IPv4 (WHATWG URL "ends in a
		// number"): out-of-range parts fail, and short, hex or octal forms
		// are re-serialised, so only canonical dotted decimal can match.
		if a, err := netip.ParseAddr(u.Hostname()); err != nil || !a.Is4() {
			return refuse("numeric host must be a dotted-decimal IPv4 address (four parts 0-255, no leading zeros)")
		}
	case !validOriginHostname(u.Hostname()):
		return refuse("host must be a DNS name or IPv4 address in ASCII (letters, digits, '-', '_', non-empty dot-separated labels)")
	}
	if strings.HasSuffix(u.Host, ":") {
		return refuse("port must be 1-65535 (empty port after \":\")")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return refuse("port must be 1-65535")
		}
	}
	// Scheme and host are case-insensitive (allowsOrigin matches with
	// strings.EqualFold), so only the spelling's case may differ from the
	// scheme://host[:port] a browser sends.
	if !strings.EqualFold(origin, u.Scheme+"://"+u.Host) {
		return refuse("must be exactly scheme://host[:port], as a browser sends it")
	}
	return nil
}

// validOriginHostname reports whether h is a domain or IPv4 host in the ASCII form a browser serializes.
func validOriginHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

// hostEndsInNumber reports whether a browser's URL parser treats h as an
// IPv4 host (WHATWG URL "ends in a number"): its last dot-separated label,
// after one trailing empty label is dropped, is all ASCII digits or "0x"
// followed by hex digits.
func hostEndsInNumber(h string) bool {
	h = strings.TrimSuffix(h, ".")
	last := h[strings.LastIndex(h, ".")+1:]
	if last == "" {
		return false
	}
	digits, base := last, "0123456789"
	if len(last) >= 2 && last[0] == '0' && (last[1] == 'x' || last[1] == 'X') {
		digits, base = last[2:], "0123456789abcdefABCDEF"
	}
	for i := 0; i < len(digits); i++ {
		if !strings.ContainsRune(base, rune(digits[i])) {
			return false
		}
	}
	return true
}
