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

package ecdhkdf

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestDerive_NilParamsReturnsCallersError(t *testing.T) {
	errCaller := errors.New("caller: nil params")
	key, err := Derive([]byte("secret"), nil, errCaller)
	if err != errCaller || key != nil {
		t.Fatalf("Derive(nil params) = %x, %v; want nil and the caller's error", key, err)
	}
}

func TestDerive_MatchesKDFParams(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5a}, 32)
	params := types.DefaultKDFParams()
	want, err := params.Derive(secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Derive(secret, params, errors.New("unused"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || !bytes.Equal(got, want) {
		t.Fatalf("Derive = %x; want %x", got, want)
	}
}
