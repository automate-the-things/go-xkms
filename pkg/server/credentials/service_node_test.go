package credentials

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// fakeNodeCredentials stands in for the go-qrdb node credential service
// (Services().Credential), which owns the __sys:credentials layout.
type fakeNodeCredentials struct {
	mu        sync.Mutex
	values    map[string][]byte
	submitted []string
}

func newFakeNodeCredentials() *fakeNodeCredentials {
	return &fakeNodeCredentials{values: map[string][]byte{}}
}

func (f *fakeNodeCredentials) CredentialStore(_ context.Context, name string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.values[name] = append([]byte(nil), value...)
	return nil
}

func (f *fakeNodeCredentials) CredentialRetrieveBuffer(_ context.Context, name string) (*secure.Buffer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.values[name]
	if !ok {
		return nil, errors.New("credential not found")
	}
	return secure.NewBufferFromBytes(append([]byte(nil), v...))
}

func (f *fakeNodeCredentials) CredentialSubmit(_ context.Context, name string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.submitted = append(f.submitted, name)
	f.values[name] = append([]byte(nil), value...)
	return nil
}

func (f *fakeNodeCredentials) CredentialDelete(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.values, name)
	return nil
}

func (f *fakeNodeCredentials) CredentialList(_ context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]string, 0, len(f.values))
	for n := range f.values {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func TestNewNodeBacked_NilNodeRefused(t *testing.T) {
	svc, err := NewNodeBacked(nil)
	if !errors.Is(err, ErrNilNodeCredentials) {
		t.Fatalf("NewNodeBacked(nil) error = %v, want ErrNilNodeCredentials", err)
	}
	if svc != nil {
		t.Fatalf("NewNodeBacked(nil) returned a service")
	}
}

func TestNewNodeBacked_ReadsAndWritesThroughNode(t *testing.T) {
	ctx := context.Background()
	node := newFakeNodeCredentials()

	svc, err := NewNodeBacked(node)
	if err != nil {
		t.Fatalf("NewNodeBacked: %v", err)
	}
	if got := svc.Strategy(); got != StrategyBarrier {
		t.Fatalf("Strategy() = %q, want %q", got, StrategyBarrier)
	}

	if err := svc.StoreCredential(ctx, "pin", []byte("1234")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}
	if string(node.values["pin"]) != "1234" {
		t.Fatalf("node did not receive the stored credential")
	}

	buf, err := svc.RetrieveCredentialBuffer(ctx, "pin")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	got, err := secure.CopyOut(buf)
	if err != nil {
		t.Fatalf("CopyOut: %v", err)
	}
	if string(got) != "1234" {
		t.Fatalf("retrieved %q, want %q", got, "1234")
	}
	secure.Wipe(got)

	if err := svc.SubmitCredential(ctx, "rawpin", []byte("5678")); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}
	if len(node.submitted) != 1 || node.submitted[0] != "rawpin" {
		t.Fatalf("node submit calls = %v, want [rawpin]", node.submitted)
	}

	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(names) != 2 || names[0] != "pin" || names[1] != "rawpin" {
		t.Fatalf("ListCredentials = %v, want [pin rawpin]", names)
	}

	if err := svc.DeleteCredential(ctx, "pin"); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if _, ok := node.values["pin"]; ok {
		t.Fatalf("node still holds the deleted credential")
	}
}
