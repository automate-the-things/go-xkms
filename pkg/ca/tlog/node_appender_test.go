package tlog

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"
)

type ctxKey struct{}

// fakeVlog records VlogCreate and VlogAppend calls; a log exists once it
// is created.
type fakeVlog struct {
	transport.VlogClient
	created  []*vlogwire.CreateRequest
	appended []*vlogwire.AppendRequest
	exists   map[string]bool
	ctxVals  []any
}

func (f *fakeVlog) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	f.created = append(f.created, req)
	if f.exists[req.Log] {
		return nil, &LogExistsError{}
	}
	f.exists[req.Log] = true
	return &vlogwire.CreateResult{}, nil
}

func (f *fakeVlog) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	f.ctxVals = append(f.ctxVals, ctx.Value(ctxKey{}))
	if !f.exists[req.Log] {
		return nil, &LogNotFoundError{}
	}
	f.appended = append(f.appended, req)
	return &vlogwire.AppendResult{Count: 1}, nil
}

type fakeClient struct{ v *fakeVlog }

func (c fakeClient) Vlog() transport.VlogClient { return c.v }

func newBoundProvider(t *testing.T) *HeadSignerProvider {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return NewHeadSignerProvider(fixedCA(newTestCA(t, "appender-ca", k)))
}

func TestNodeAppender_CreatesMissingLogThenAppendsOneEntry(t *testing.T) {
	fv := &fakeVlog{exists: map[string]bool{}}
	a := NewNodeAppender(fakeClient{v: fv}, NodeAppenderConfig{
		Tenant: "system",
		Keys:   newBoundProvider(t),
		Context: func(ctx context.Context) (context.Context, error) {
			return context.WithValue(ctx, ctxKey{}, "caller"), nil
		},
	})
	require.NoError(t, a.Append(context.Background(), LogIssuance, []byte("e1")))
	require.NoError(t, a.Append(context.Background(), LogIssuance, []byte("e2")))

	require.Len(t, fv.created, 1)
	require.Equal(t, LogIssuance, fv.created[0].Log)
	require.Equal(t, "system/issuance", fv.created[0].Origin)
	require.Equal(t, qrdbsdk.HeadSignatureECDSAP256SHA256, fv.created[0].SigningKeyType)
	require.Len(t, fv.appended, 2)
	require.Equal(t, [][]byte{[]byte("e1")}, fv.appended[0].Entries)
	require.Equal(t, [][]byte{[]byte("e2")}, fv.appended[1].Entries)
	for _, v := range fv.ctxVals {
		require.Equal(t, "caller", v, "every call runs in the configured caller context")
	}
}

func TestNodeAppender_ExistingLogSkipsCreate(t *testing.T) {
	// The log exists, but this appender has not seen it yet: the append
	// succeeds without a create.
	fv := &fakeVlog{exists: map[string]bool{LogRevocation: true}}
	a := NewNodeAppender(fakeClient{v: fv}, NodeAppenderConfig{Tenant: "system", Keys: newBoundProvider(t)})
	require.NoError(t, a.Append(context.Background(), LogRevocation, []byte("e")))
	require.Empty(t, fv.created)
	require.Len(t, fv.appended, 1)
}

func TestNodeAppender_UnboundCAFails(t *testing.T) {
	unbound := NewHeadSignerProvider(func(context.Context) (CA, error) { return nil, nil })
	for name, keys := range map[string]KeyTypeSource{"unbound provider": unbound, "no key source": nil} {
		t.Run(name, func(t *testing.T) {
			fv := &fakeVlog{exists: map[string]bool{}}
			a := NewNodeAppender(fakeClient{v: fv}, NodeAppenderConfig{Tenant: "system", Keys: keys})
			err := a.Append(context.Background(), LogIssuance, []byte("e"))
			var unboundErr *CAUnboundError
			require.ErrorAs(t, err, &unboundErr)
			require.Empty(t, fv.created)
			require.Empty(t, fv.appended)
		})
	}
}

func TestNodeAppender_ContextErrorFails(t *testing.T) {
	fv := &fakeVlog{exists: map[string]bool{LogIssuance: true}}
	cause := errors.New("no identity")
	a := NewNodeAppender(fakeClient{v: fv}, NodeAppenderConfig{
		Tenant: "system", Keys: newBoundProvider(t),
		Context: func(context.Context) (context.Context, error) { return nil, cause },
	})
	require.ErrorIs(t, a.Append(context.Background(), LogIssuance, []byte("e")), cause)
	require.Empty(t, fv.appended)
}

// A CA key no log checkpoint can be signed with turns the CA's log off: the
// append returns nil and neither creates nor appends, so issuance goes on
// (go-qrdb's verifiable log signs heads with Ed25519 and ECDSA P-256 only).
func TestNodeAppender_UnsupportedKeyAppendsNothing(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	for name, key := range map[string]crypto.Signer{"RSA": rsaKey, "ECDSA P-384": p384} {
		t.Run(name, func(t *testing.T) {
			p := NewHeadSignerProvider(fixedCA(newTestCA(t, "log-ca", key)))
			_, kerr := p.KeyType(context.Background())
			require.True(t, IsUnsupportedKey(kerr), "the provider reports the key unsupported: %v", kerr)

			fv := &fakeVlog{exists: map[string]bool{}}
			a := NewNodeAppender(fakeClient{v: fv}, NodeAppenderConfig{Tenant: "system", Keys: p})
			require.NoError(t, a.Append(context.Background(), LogIssuance, []byte("e")))
			require.Empty(t, fv.created)
			require.Empty(t, fv.appended)
			require.Empty(t, fv.ctxVals, "the node is not called")
		})
	}
}

func TestIsUnsupportedKey(t *testing.T) {
	require.True(t, IsUnsupportedKey(&UnsupportedKeyError{Key: "RSA"}))
	require.True(t, IsUnsupportedKey(fmt.Errorf("wrapped: %w", &UnsupportedKeyError{Key: "RSA"})))
	require.False(t, IsUnsupportedKey(&CAUnboundError{}))
	require.False(t, IsUnsupportedKey(nil))
}

// KeyType reports the CA key's head signature type, refuses while no CA is
// bound, and names a key go-qrdb cannot sign heads with as unsupported.
func TestHeadSignerProvider_KeyType(t *testing.T) {
	ctx := context.Background()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	typ, err := NewHeadSignerProvider(fixedCA(newTestCA(t, "ec-ca", ecKey))).KeyType(ctx)
	require.NoError(t, err)
	require.Equal(t, qrdbsdk.HeadSignatureECDSAP256SHA256, typ)

	typ, err = NewHeadSignerProvider(fixedCA(newTestCA(t, "ed-ca", edKey))).KeyType(ctx)
	require.NoError(t, err)
	require.Equal(t, qrdbsdk.HeadSignatureEd25519, typ)

	_, err = NewHeadSignerProvider(fixedCA(newTestCA(t, "rsa-ca", rsaKey))).KeyType(ctx)
	var unsupported *UnsupportedKeyError
	require.ErrorAs(t, err, &unsupported)
	require.Equal(t, "rsa-ca", unsupported.CA)
	require.Equal(t, "RSA-2048", unsupported.Key)

	_, err = NewHeadSignerProvider(func(context.Context) (CA, error) { return nil, nil }).KeyType(ctx)
	var unbound *CAUnboundError
	require.ErrorAs(t, err, &unbound)

	cause := errors.New("resolver down")
	_, err = NewHeadSignerProvider(func(context.Context) (CA, error) { return nil, cause }).KeyType(ctx)
	require.ErrorIs(t, err, cause)
	require.False(t, IsUnsupportedKey(err))
}
