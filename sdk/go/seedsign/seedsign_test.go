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

package seedsign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/cryptoagility"
)

func TestExports_SignThenVerify(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	allowed := cryptoagility.NewSet("ECDSA-SHA384")
	scheme, err := ChooseScheme(nil, allowed, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	ref := KeyRef{ID: "seed", Version: 1}
	var sign SignFunc = func(_ context.Context, pae []byte, _ cryptoagility.Name) ([]byte, error) {
		digest := sha512.Sum384(pae)
		return ecdsa.SignASN1(rand.Reader, key, digest[:])
	}
	envelope, err := Sign(context.Background(), []byte(`{"version":1}`), scheme, ref, sign)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier([]Pin{{Ref: ref, Key: key.Public()}}, allowed)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := v.Verify(context.Background(), envelope)
	if err != nil || string(payload) != `{"signature_scheme":"ECDSA-SHA384","version":1}` {
		t.Errorf("Verify = %s, %v", payload, err)
	}
	other, err := NewVerifier([]Pin{{Ref: KeyRef{ID: "other", Version: 1}, Key: key.Public()}}, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Verify(context.Background(), envelope); !errors.Is(err, ErrNoPinnedSignature) {
		t.Errorf("Verify under another pin = %v, want ErrNoPinnedSignature", err)
	}
}
