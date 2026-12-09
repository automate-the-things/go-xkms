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

package credentials

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// fakeNodeCredentials is an in-memory NodeCredentialServicer.
type fakeNodeCredentials struct {
	values map[string][]byte
}

func (f *fakeNodeCredentials) CredentialStore(_ context.Context, name string, value []byte) error {
	f.values[name] = slices.Clone(value)
	return nil
}

func (f *fakeNodeCredentials) CredentialRetrieveBuffer(_ context.Context, name string) (*secure.Buffer, error) {
	v, ok := f.values[name]
	if !ok {
		return nil, ErrCredentialNotFound
	}
	return secure.NewBufferFromBytes(slices.Clone(v))
}

func (f *fakeNodeCredentials) CredentialSubmit(ctx context.Context, name string, value []byte) error {
	return f.CredentialStore(ctx, name, value)
}

func (f *fakeNodeCredentials) CredentialDelete(_ context.Context, name string) error {
	if _, ok := f.values[name]; !ok {
		return ErrCredentialNotFound
	}
	delete(f.values, name)
	return nil
}

func (f *fakeNodeCredentials) CredentialList(_ context.Context) ([]string, error) {
	names := make([]string, 0, len(f.values))
	for name := range f.values {
		names = append(names, name)
	}
	return names, nil
}

func TestNewNodeBacked_NilServicer(t *testing.T) {
	if _, err := NewNodeBacked(nil); !errors.Is(err, ErrNilNodeCredentialService) {
		t.Fatalf("NewNodeBacked(nil) error = %v, want ErrNilNodeCredentialService", err)
	}
}

func TestNewNodeBacked_RoundTripsThroughTheNode(t *testing.T) {
	ctx := context.Background()
	node := &fakeNodeCredentials{values: map[string][]byte{}}
	svc, err := NewNodeBacked(node)
	if err != nil {
		t.Fatalf("NewNodeBacked: %v", err)
	}
	if svc.Strategy() != StrategyBarrier || !svc.AutoUnsealAvailable() {
		t.Fatalf("strategy = %q, auto-unseal = %v; want barrier, true", svc.Strategy(), svc.AutoUnsealAvailable())
	}

	if err := svc.StoreCredential(ctx, "pin-b", []byte("b")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}
	if err := svc.SubmitCredential(ctx, "pin-a", []byte("a")); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}
	if got := string(node.values["pin-b"]); got != "b" {
		t.Fatalf("node holds %q for pin-b, want b", got)
	}

	buf, err := svc.RetrieveCredentialBuffer(ctx, "pin-a")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	same, err := buf.EqualBytes([]byte("a"))
	buf.Destroy()
	if err != nil || !same {
		t.Fatalf("retrieved value mismatch (err %v)", err)
	}

	names, err := svc.ListCredentials(ctx)
	if err != nil || !slices.Equal(names, []string{"pin-a", "pin-b"}) {
		t.Fatalf("ListCredentials = %v, %v; want sorted [pin-a pin-b]", names, err)
	}

	if err := svc.DeleteCredential(ctx, "pin-a"); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if _, err := svc.RetrieveCredentialBuffer(ctx, "pin-a"); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("retrieve after delete = %v, want ErrCredentialNotFound", err)
	}
}
