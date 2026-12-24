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

package appraisal

import (
	"strings"
	"unicode/utf8"
)

// imaPath is the form in which an appraisal names a measured path. A Linux
// path is any bytes but NUL, and a JSON string holds UTF-8 only: Go's JSON
// encoder writes each invalid byte as U+FFFD, so two distinct paths could be
// named alike in a stored result and a signed claim. imaPath writes each
// '%' and each byte that is not part of valid UTF-8 as %XX (upper-case hex)
// and leaves every other byte as is: a valid UTF-8 path without '%' is named
// unchanged, and url.PathUnescape restores the measured bytes exactly.
func imaPath(path string) string {
	if utf8.ValidString(path) && !strings.Contains(path, "%") {
		return path
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(path) + 8)
	for i := 0; i < len(path); {
		r, size := utf8.DecodeRuneInString(path[i:])
		switch {
		case r == utf8.RuneError && size == 1, path[i] == '%':
			b.WriteByte('%')
			b.WriteByte(hex[path[i]>>4])
			b.WriteByte(hex[path[i]&0x0F])
		default:
			b.WriteString(path[i : i+size])
		}
		i += size
	}
	return b.String()
}
