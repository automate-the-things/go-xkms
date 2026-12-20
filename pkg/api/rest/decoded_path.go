// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package rest

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ErrEncodedPathSegment is the refusal for a request path whose
// percent-decoding changes its segments: an encoded "/" splits a segment,
// or an encoded "." or ".." decodes to a dot segment.
var ErrEncodedPathSegment = errors.New("rest: request path encodes a segment separator or dot segment")

// DecodedPathMiddleware makes the router match on the decoded path. chi
// routes on URL.RawPath whenever it is set, so without it an escaped path
// such as /api%2Fv1/... would be matched segment by segment differently from
// the path every handler and middleware reads from URL.Path. A path whose
// decoding changes its segments is refused with 400; any other request has
// RawPath cleared, so routing, authorization and handlers all see the one
// decoded path. It must run ahead of the router (go-xkms#3295).
func DecodedPathMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "" {
			if !decodingKeepsSegments(r.URL.RawPath) {
				writeError(w, ErrEncodedPathSegment, http.StatusBadRequest)
				return
			}
			r.URL.RawPath = ""
		}
		next.ServeHTTP(w, r)
	})
}

// decodingKeepsSegments reports whether each "/"-separated segment of the
// escaped path raw decodes to one segment that is not a dot segment it was
// not already.
func decodingKeepsSegments(raw string) bool {
	for segment := range strings.SplitSeq(raw, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || strings.Contains(decoded, "/") {
			return false
		}
		if decoded != segment && (decoded == "." || decoded == "..") {
			return false
		}
	}
	return true
}
