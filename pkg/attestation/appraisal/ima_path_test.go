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
	"encoding/json"
	"net/url"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// TestIMAPath_Reversible names every path so that url.PathUnescape restores
// its bytes, and leaves a valid UTF-8 path without '%' unchanged (#3376).
func TestIMAPath_Reversible(t *testing.T) {
	for path, want := range map[string]string{
		"/usr/bin/bash":           "/usr/bin/bash",
		"/usr/lib/a file, spaced": "/usr/lib/a file, spaced",
		"/opt/café":               "/opt/café",
		"/opt/�":                  "/opt/�",
		"/opt/\xff":               "/opt/%FF",
		"/opt/\xfe":               "/opt/%FE",
		"/opt/100%":               "/opt/100%25",
		"/opt/%FF":                "/opt/%25FF",
		"/opt/\xc3":               "/opt/%C3",
	} {
		got := imaPath(path)
		if got != want {
			t.Errorf("imaPath(%q) = %q, want %q", path, got, want)
		}
		back, err := url.PathUnescape(got)
		if err != nil || back != path {
			t.Errorf("PathUnescape(%q) = %q, %v; want %q", got, back, err, path)
		}
	}
}

// TestAppraise_NonUTF8PathsStayDistinct names two measured paths that differ
// only in invalid UTF-8 bytes distinctly, through the result's JSON form,
// the form stored and signed (#3376).
func TestAppraise_NonUTF8PathsStayDistinct(t *testing.T) {
	nonce := []byte("ima-nonce")
	w := newIMAWorld(t, imaBoot())
	list, pcr10 := genuineIMAList(appraisaltest.IMAFile("/opt/\xff", []byte("a")), appraisaltest.IMAFile("/opt/\xfe", []byte("b")))
	result := w.appraiseIMA(t, withPCR(10, pcr10), list, nonce, nonce)

	enc, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var back AttestationResult
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatal(err)
	}
	m := back.IMAMeasurements
	if m == nil || !slices.Equal(m.Unknown, []string{"/opt/%FF", "/opt/%FE"}) {
		t.Fatalf("unknown = %+v, want both paths named distinctly", m)
	}
	for i, want := range []string{"/opt/\xff", "/opt/\xfe"} {
		if got, err := url.PathUnescape(m.Unknown[i]); err != nil || got != want {
			t.Fatalf("PathUnescape(%q) = %q, %v; want %q", m.Unknown[i], got, err, want)
		}
	}
}
