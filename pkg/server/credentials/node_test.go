package credentials

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/secure"
	"github.com/stretchr/testify/require"
)

// fakeNodeCredentials keeps credentials in a map, as the node's service keeps
// them in its replicated store.
type fakeNodeCredentials struct {
	values map[string][]byte
}

func (f *fakeNodeCredentials) CredentialStore(_ context.Context, name string, value []byte) error {
	f.values[name] = append([]byte(nil), value...)
	return nil
}

func (f *fakeNodeCredentials) CredentialRetrieveBuffer(_ context.Context, name string) (*secure.Buffer, error) {
	v, ok := f.values[name]
	if !ok {
		return nil, ErrCredentialNotFound
	}
	return secure.NewBufferFromBytes(append([]byte(nil), v...))
}

func (f *fakeNodeCredentials) CredentialSubmit(ctx context.Context, name string, value []byte) error {
	return f.CredentialStore(ctx, name, value)
}

func (f *fakeNodeCredentials) CredentialDelete(_ context.Context, name string) error {
	delete(f.values, name)
	return nil
}

func (f *fakeNodeCredentials) CredentialList(context.Context) ([]string, error) {
	names := make([]string, 0, len(f.values))
	for n := range f.values {
		names = append(names, n)
	}
	return names, nil
}

func TestNewNodeBarrier_RefusesNilNode(t *testing.T) {
	_, err := NewNodeBarrier(nil)
	require.ErrorIs(t, err, ErrNilBarrier)
}

func TestNewNodeBarrier_DelegatesToNodeService(t *testing.T) {
	ctx := context.Background()
	node := &fakeNodeCredentials{values: map[string][]byte{}}
	svc, err := NewNodeBarrier(node)
	require.NoError(t, err)
	require.Equal(t, StrategyBarrier, svc.Strategy())
	require.True(t, svc.AutoUnsealAvailable())

	require.NoError(t, svc.StoreCredential(ctx, "pin", []byte("1234")))
	require.Equal(t, []byte("1234"), node.values["pin"])

	buf, err := svc.RetrieveCredentialBuffer(ctx, "pin")
	require.NoError(t, err)
	same, err := buf.EqualBytes([]byte("1234"))
	buf.Destroy()
	require.NoError(t, err)
	require.True(t, same)

	require.NoError(t, svc.SubmitCredential(ctx, "auth", []byte("x")))
	names, err := svc.ListCredentials(ctx)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"pin", "auth"}, names)

	require.NoError(t, svc.DeleteCredential(ctx, "pin"))
	_, err = svc.RetrieveCredentialBuffer(ctx, "pin")
	require.ErrorIs(t, err, ErrCredentialNotFound)
}
