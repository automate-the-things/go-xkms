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

package xkms

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

func TestWithXKMSFactorVerifiers_MTLSLoginWithoutProofRefuses(t *testing.T) {
	if got := len(WithXKMSFactorVerifiers(AuthFactorOptions{})); got == 0 {
		t.Fatal("WithXKMSFactorVerifiers returned no options")
	}
	var mtls []interface {
		Verify(context.Context, *qrdb.AuthFactor, qrdbtransport.VerifyChallenge) error
	}
	for _, v := range xkmsFactorVerifiers(AuthFactorOptions{}) {
		if v.Type() == qrdbtransport.FactorTypeMTLS {
			mtls = append(mtls, v)
		}
	}
	if len(mtls) != 1 {
		t.Fatalf("xkmsFactorVerifiers registered %d mtls verifiers, want 1", len(mtls))
	}
	lookup := sha256.Sum256([]byte("client certificate"))
	factor := &qrdb.AuthFactor{ID: "f", UserID: 1, Type: qrdb.AuthFactorMTLS, Credential: lookup[:]}
	err := mtls[0].Verify(context.Background(), factor, qrdbtransport.VerifyChallenge{
		Type:  qrdbtransport.FactorTypeMTLS,
		Nonce: []byte("nonce"),
	})
	var notConfigured *FactorVerifierNotConfiguredError
	if !errors.As(err, &notConfigured) {
		t.Fatalf("Verify = %v, want *FactorVerifierNotConfiguredError", err)
	}
}
