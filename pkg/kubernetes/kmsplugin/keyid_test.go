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

//go:build kubernetes

package kmsplugin

import (
	"errors"
	"strings"
	"testing"
)

func TestKeyID_ParseRefusals(t *testing.T) {
	longest := strings.Repeat("k", MaxKeyNameLength)
	refused := map[string]string{
		"empty":               "",
		"no separator":        "cluster-kek",
		"empty name":          "/1",
		"empty version":       "cluster-kek/",
		"two separators":      "cluster-kek/1/2",
		"version zero":        "cluster-kek/0",
		"leading zero":        "cluster-kek/01",
		"plus sign":           "cluster-kek/+1",
		"minus sign":          "cluster-kek/-1",
		"hex version":         "cluster-kek/0x1",
		"space in version":    "cluster-kek/ 1",
		"version overflow":    "cluster-kek/4294967296",
		"name over 255":       longest + "k/1",
		"name with colon":     "software:cluster-kek/1",
		"name with space":     "cluster kek/1",
		"name with non-ascii": "clüster-kek/1",
		"over 1 kB":           strings.Repeat("k", MaxKeyIDSize) + "/1",
	}
	for name, in := range refused {
		t.Run(name, func(t *testing.T) {
			if got, err := parseKeyID(in); !errors.Is(err, ErrMalformedKeyID) {
				t.Fatalf("parseKeyID(%q) = %+v, %v; want ErrMalformedKeyID", in, got, err)
			}
		})
	}

	accepted := map[string]keyID{
		"cluster-kek/1":            {name: "cluster-kek", version: 1},
		"a.b_c-D9/4294967295":      {name: "a.b_c-D9", version: 4294967295},
		longest + "/10":            {name: longest, version: 10},
		"cluster-kek/" + "1234567": {name: "cluster-kek", version: 1234567},
	}
	for in, want := range accepted {
		got, err := parseKeyID(in)
		if err != nil || got != want {
			t.Fatalf("parseKeyID(%q) = %+v, %v; want %+v", in, got, err, want)
		}
		if got.String() != in {
			t.Fatalf("String() = %q, want %q", got.String(), in)
		}
	}
}
