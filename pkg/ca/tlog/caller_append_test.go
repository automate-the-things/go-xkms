package tlog

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"
)

const testCallerID = "spiffe://acme/svc/deployer"

// indexVlog answers each append with the next index of its log.
type indexVlog struct {
	*fakeVlog
	next      map[string]uint64
	createCtx []any
}

func (v *indexVlog) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	v.createCtx = append(v.createCtx, ctx.Value(ctxKey{}))
	return v.fakeVlog.VlogCreate(ctx, req)
}

func (v *indexVlog) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	if _, err := v.fakeVlog.VlogAppend(ctx, req); err != nil {
		return nil, err
	}
	i := v.next[req.Log]
	v.next[req.Log]++
	return &vlogwire.AppendResult{FirstIndex: i, Count: 1}, nil
}

type indexClient struct{ v *indexVlog }

func (c indexClient) Vlog() transport.VlogClient { return c.v }

func newIndexVlog() *indexVlog {
	return &indexVlog{fakeVlog: &fakeVlog{exists: map[string]bool{}}, next: map[string]uint64{}}
}

func TestNodeAppender_AppendIndexedAnswersTheIndex(t *testing.T) {
	v := newIndexVlog()
	a := NewNodeAppender(indexClient{v}, NodeAppenderConfig{Tenant: "acme", Keys: newBoundProvider(t)})
	for want := uint64(0); want < 3; want++ {
		got, err := a.AppendIndexed(context.Background(), LogExternal, []byte("e"))
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	require.Len(t, v.created, 1)
	require.Equal(t, "acme/external", v.created[0].Origin)
}

// answerVlog answers every append with the same result.
type answerVlog struct {
	transport.VlogClient
	res *vlogwire.AppendResult
}

func (v answerVlog) VlogAppend(context.Context, *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	return v.res, nil
}

type answerClient struct{ v answerVlog }

func (c answerClient) Vlog() transport.VlogClient { return c.v }

func TestNodeAppender_RefusesUnconfirmedAppend(t *testing.T) {
	for name, res := range map[string]*vlogwire.AppendResult{
		"no result":   nil,
		"no entry":    {FirstIndex: 4},
		"two entries": {FirstIndex: 4, Count: 2},
	} {
		t.Run(name, func(t *testing.T) {
			a := NewNodeAppender(answerClient{answerVlog{res: res}}, NodeAppenderConfig{Tenant: "acme", Keys: newBoundProvider(t)})
			index, err := a.AppendIndexed(context.Background(), LogExternal, []byte("e"))
			require.ErrorContains(t, err, "append to external not confirmed")
			require.Zero(t, index)
			require.Error(t, a.Append(context.Background(), LogExternal, []byte("e")))
		})
	}
}

func TestNodeAppender_AppendIndexedRefusesUnsupportedKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	v := newIndexVlog()
	a := NewNodeAppender(indexClient{v}, NodeAppenderConfig{
		Tenant: "acme", Keys: NewHeadSignerProvider(fixedCA(newTestCA(t, "rsa-ca", key))),
	})
	_, err = a.AppendIndexed(context.Background(), LogExternal, []byte("e"))
	require.True(t, IsUnsupportedKey(err), "got %v", err)
	require.Empty(t, v.created)
	require.Empty(t, v.appended)
}

// Only the creation of a missing log runs in CreateContext; both appends
// stay under the caller.
func TestNodeAppender_CreateContextCoversTheCreateOnly(t *testing.T) {
	v := newIndexVlog()
	a := NewNodeAppender(indexClient{v}, NodeAppenderConfig{
		Tenant: "acme", Keys: newBoundProvider(t),
		CreateContext: func(ctx context.Context) (context.Context, error) {
			return context.WithValue(ctx, ctxKey{}, "creator"), nil
		},
	})
	ctx := context.WithValue(context.Background(), ctxKey{}, "caller")
	_, err := a.AppendIndexed(ctx, LogExternal, []byte("e"))
	require.NoError(t, err)
	require.Equal(t, []any{"creator"}, v.createCtx)
	require.Equal(t, []any{"caller", "caller"}, v.ctxVals)
}

func TestNodeAppender_CreateContextErrorFails(t *testing.T) {
	cause := errors.New("no creator")
	v := newIndexVlog()
	a := NewNodeAppender(indexClient{v}, NodeAppenderConfig{
		Tenant: "acme", Keys: newBoundProvider(t),
		CreateContext: func(context.Context) (context.Context, error) { return nil, cause },
	})
	_, err := a.AppendIndexed(context.Background(), LogExternal, []byte("e"))
	require.ErrorIs(t, err, cause)
	require.Empty(t, v.created)
	require.Empty(t, v.appended)
}

func TestNewCallerEntry_EveryCallerKind(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	for kind, tc := range map[string]struct {
		doc  CallerDocument
		want Entry
	}{
		KindExternal:                   {CallerDocument{Event: "deploy", SHA256: sum}, External{"deploy", sum, testCallerID}},
		KindManifestHead:               {CallerDocument{SHA256: sum}, ManifestHead{sum, testCallerID}},
		KindManifestHeadRevoked:        {CallerDocument{SHA256: sum, Reason: "bad"}, ManifestHeadRevoked{sum, "bad", testCallerID}},
		KindManifestDeclaration:        {CallerDocument{SHA256: sum}, ManifestDeclaration{sum, testCallerID}},
		KindManifestDeclarationRevoked: {CallerDocument{SHA256: sum, Reason: "bad"}, ManifestDeclarationRevoked{sum, "bad", testCallerID}},
		KindRegistryRevision:           {CallerDocument{SHA256: sum}, RegistryRevision{sum, testCallerID}},
	} {
		t.Run(kind, func(t *testing.T) {
			got, err := NewCallerEntry(kind, tc.doc, testCallerID)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			require.Equal(t, kind, got.Kind())
		})
	}
}

func TestNewCallerEntry_Refusals(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	for _, kind := range []string{KindCertIssued, KindImageSigned, KindRevoked, KindCeremony} {
		_, err := NewCallerEntry(kind, CallerDocument{SHA256: sum}, testCallerID)
		var reserved *ReservedKindError
		require.ErrorAs(t, err, &reserved, kind)
		require.Equal(t, kind, reserved.Kind)
	}
	for _, kind := range []string{"", "External", "other"} {
		_, err := NewCallerEntry(kind, CallerDocument{SHA256: sum}, testCallerID)
		var unknown *UnknownKindError
		require.ErrorAs(t, err, &unknown, kind)
	}
	for name, tc := range map[string]struct {
		kind, id string
		doc      CallerDocument
		cause    error
	}{
		"event on a head":    {KindManifestHead, testCallerID, CallerDocument{Event: "x", SHA256: sum}, ErrFieldNotOfKind},
		"reason on external": {KindExternal, testCallerID, CallerDocument{Event: "x", SHA256: sum, Reason: "r"}, ErrFieldNotOfKind},
		"no reason":          {KindManifestHeadRevoked, testCallerID, CallerDocument{SHA256: sum}, ErrReasonEmpty},
		"bad digest":         {KindRegistryRevision, testCallerID, CallerDocument{SHA256: "ab"}, ErrDigestInvalid},
		"no caller":          {KindManifestHead, "", CallerDocument{SHA256: sum}, ErrSPIFFEIDInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewCallerEntry(tc.kind, tc.doc, tc.id)
			require.ErrorIs(t, err, tc.cause)
		})
	}
}
