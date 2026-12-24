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

package pbconv

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestAppraiseAttestationQuoteRequestToProto_RefusesIMALog: the gRPC
// request has no field for an IMA measurement list, so the conversion
// refuses a request that carries one, empty or not, instead of returning
// a request without it.
func TestAppraiseAttestationQuoteRequestToProto_RefusesIMALog(t *testing.T) {
	for name, list := range map[string][]byte{"empty": {}, "list": []byte("entries")} {
		t.Run(name, func(t *testing.T) {
			out, err := AppraiseAttestationQuoteRequestToProto(&transport.AppraiseAttestationQuoteRequest{Quote: []byte("q"), IMALog: list})
			if out != nil || !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("ToProto = %v, %v; want a refusal", out, err)
			}
		})
	}
	out, err := AppraiseAttestationQuoteRequestToProto(&transport.AppraiseAttestationQuoteRequest{Quote: []byte("q")})
	if err != nil || string(out.GetQuote()) != "q" {
		t.Fatalf("ToProto without a list = %v, %v", out, err)
	}
}
