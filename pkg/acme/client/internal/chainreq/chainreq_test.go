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

package chainreq

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
)

type fakeClient struct{ chain []*x509.Certificate }
type fakeRequest struct{}

func TestRequest_RunsRegisteredImplementation(t *testing.T) {
	saved := impl
	t.Cleanup(func() { impl = saved })

	want := []*x509.Certificate{{}, {}}
	Register(func(_ context.Context, c *fakeClient, _ *fakeRequest) ([]*x509.Certificate, error) {
		return c.chain, nil
	})

	got, err := Request(context.Background(), &fakeClient{chain: want}, &fakeRequest{})
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("Request returned %d certificates, want %d", len(got), len(want))
	}
}

func TestRequest_OtherTypesNotRegistered(t *testing.T) {
	saved := impl
	t.Cleanup(func() { impl = saved })

	Register(func(context.Context, *fakeClient, *fakeRequest) ([]*x509.Certificate, error) {
		return nil, nil
	})

	_, err := Request(context.Background(), "client", 1)
	if !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("Request with unregistered types: err = %v, want ErrNotRegistered", err)
	}
}
