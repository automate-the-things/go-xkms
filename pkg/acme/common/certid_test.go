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

package common_test

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
)

// RFC 9773 §4.1 example: AKI keyIdentifier and DER serial 00:87:65:43:21.
const (
	rfc9773AKIHex = "69885b6b87464041e1b37b847ba0ae2cde01c8d4"
	rfc9773CertID = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
)

func rfc9773AKI(t *testing.T) []byte {
	t.Helper()
	aki, err := hex.DecodeString(rfc9773AKIHex)
	if err != nil {
		t.Fatalf("decode AKI: %v", err)
	}
	return aki
}

func TestCertID_RFC9773Vector(t *testing.T) {
	aki := rfc9773AKI(t)
	serial := big.NewInt(0x87654321)

	t.Run("encode from fields", func(t *testing.T) {
		got := common.CertID{AKI: aki, Serial: serial}.String()
		if got != rfc9773CertID {
			t.Fatalf("String() = %q, want %q", got, rfc9773CertID)
		}
	})

	t.Run("encode from certificate", func(t *testing.T) {
		cert := &x509.Certificate{AuthorityKeyId: aki, SerialNumber: serial}
		id, err := common.NewCertID(cert)
		if err != nil {
			t.Fatalf("NewCertID: %v", err)
		}
		if got := id.String(); got != rfc9773CertID {
			t.Fatalf("String() = %q, want %q", got, rfc9773CertID)
		}
	})

	t.Run("parse", func(t *testing.T) {
		id, err := common.ParseCertID(rfc9773CertID)
		if err != nil {
			t.Fatalf("ParseCertID: %v", err)
		}
		if !bytes.Equal(id.AKI, aki) {
			t.Fatalf("AKI = %x, want %x", id.AKI, aki)
		}
		if id.Serial.Cmp(serial) != 0 {
			t.Fatalf("Serial = %s, want %s", id.Serial, serial)
		}
		if got := id.SerialBytes(); !bytes.Equal(got, []byte{0x00, 0x87, 0x65, 0x43, 0x21}) {
			t.Fatalf("SerialBytes() = %x, want 0087654321", got)
		}
		if got := id.String(); got != rfc9773CertID {
			t.Fatalf("round trip = %q, want %q", got, rfc9773CertID)
		}
	})

	t.Run("serial without the high bit has no leading zero", func(t *testing.T) {
		got := common.CertID{AKI: aki, Serial: big.NewInt(0x3039)}.String()
		if want := "aYhba4dGQEHhs3uEe6CuLN4ByNQ.MDk"; got != want {
			t.Fatalf("String() = %q, want %q", got, want)
		}
	})
}

func TestCertID_ParseRefusals(t *testing.T) {
	cases := []struct {
		name string
		id   string
	}{
		{"empty", ""},
		{"no separator", "aYhba4dGQEHhs3uEe6CuLN4ByNQ"},
		{"two separators", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE.AQ"},
		{"empty AKI", ".AIdlQyE"},
		{"empty serial", "aYhba4dGQEHhs3uEe6CuLN4ByNQ."},
		{"padded AKI", "aYhba4dGQEHhs3uEe6CuLN4ByNQ=.AIdlQyE"},
		{"padded serial", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE="},
		{"standard alphabet", "aYhba4dGQEHhs3uEe6CuLN4By+/.AIdlQyE"},
		{"invalid characters", "!!!.AIdlQyE"},
		{"serial with a redundant leading zero", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AAE"},
		{"negative serial", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.gA"},
		{"zero serial", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AA"},
		// The strict decoder skips CR and LF, so these decode to nothing
		// or to a value the text does not spell.
		{"serial of line breaks only", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.\r\n"},
		{"AKI of line breaks only", "\r\n.AIdlQyE"},
		{"line break inside the serial", "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdl\nQyE"},
		{"line break inside the AKI", "aYhba4dGQEHhs3uEe6\rCuLN4ByNQ.AIdlQyE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := common.ParseCertID(tc.id)
			if !errors.Is(err, common.ErrMalformedCertID) {
				t.Fatalf("ParseCertID(%q) err = %v, want ErrMalformedCertID", tc.id, err)
			}
		})
	}
}

func TestCertID_NewCertIDRefusals(t *testing.T) {
	aki := rfc9773AKI(t)
	cases := []struct {
		name string
		cert *x509.Certificate
	}{
		{"nil certificate", nil},
		{"no authority key identifier", &x509.Certificate{SerialNumber: big.NewInt(1)}},
		{"no serial", &x509.Certificate{AuthorityKeyId: aki}},
		{"zero serial", &x509.Certificate{AuthorityKeyId: aki, SerialNumber: big.NewInt(0)}},
		{"negative serial", &x509.Certificate{AuthorityKeyId: aki, SerialNumber: big.NewInt(-5)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := common.NewCertID(tc.cert)
			if !errors.Is(err, common.ErrMalformedCertID) {
				t.Fatalf("NewCertID err = %v, want ErrMalformedCertID", err)
			}
		})
	}
}
