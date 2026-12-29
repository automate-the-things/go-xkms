package tlog

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"
)

var errNoTenant = errors.New("call names no tenant")

type tenantLog struct{ tenant, log string }

// tenantVlog keeps logs per tenant, as go-qrdb's log service does: the
// tenant is the call context's, and a call without one is refused.
type tenantVlog struct {
	transport.VlogClient
	origins map[tenantLog]string
	entries map[tenantLog][]string
}

func (v *tenantVlog) key(ctx context.Context, log string) (tenantLog, error) {
	tenant, ok := ctx.Value(ctxKey{}).(string)
	if !ok {
		return tenantLog{}, errNoTenant
	}
	return tenantLog{tenant, log}, nil
}

func (v *tenantVlog) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	k, err := v.key(ctx, req.Log)
	if err != nil {
		return nil, err
	}
	if _, ok := v.origins[k]; ok {
		return nil, &LogExistsError{}
	}
	v.origins[k] = req.Origin
	return &vlogwire.CreateResult{}, nil
}

func (v *tenantVlog) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	k, err := v.key(ctx, req.Log)
	if err != nil {
		return nil, err
	}
	if _, ok := v.origins[k]; !ok {
		return nil, &LogNotFoundError{}
	}
	for _, e := range req.Entries {
		v.entries[k] = append(v.entries[k], string(e))
	}
	return &vlogwire.AppendResult{Count: 1}, nil
}

type tenantClient struct{ v *tenantVlog }

func (c tenantClient) Vlog() transport.VlogClient { return c.v }

// TestAppender_KeepsTenantsApart checks that two tenants' appenders on one
// node write the same named log each in its own tenant, under its own
// origin, with none of the other's entries. The caller's context carries the
// other tenant, which the appender's own tenant must override.
func TestAppender_KeepsTenantsApart(t *testing.T) {
	v := &tenantVlog{origins: map[tenantLog]string{}, entries: map[tenantLog][]string{}}
	keys := newBoundProvider(t)
	appender := func(tenant string) *NodeAppender {
		return NewNodeAppender(tenantClient{v}, NodeAppenderConfig{
			Tenant: tenant,
			Keys:   keys,
			Context: func(ctx context.Context) (context.Context, error) {
				return context.WithValue(ctx, ctxKey{}, tenant), nil
			},
		})
	}
	a, b := appender("tenant-a"), appender("tenant-b")
	asA := context.WithValue(context.Background(), ctxKey{}, "tenant-a")
	asB := context.WithValue(context.Background(), ctxKey{}, "tenant-b")

	require.NoError(t, a.Append(asB, LogIssuance, []byte("a1")))
	require.NoError(t, b.Append(asA, LogIssuance, []byte("b1")))
	require.NoError(t, a.Append(asB, LogIssuance, []byte("a2")))

	require.Equal(t, map[tenantLog][]string{
		{"tenant-a", LogIssuance}: {"a1", "a2"},
		{"tenant-b", LogIssuance}: {"b1"},
	}, v.entries)
	require.Equal(t, map[tenantLog]string{
		{"tenant-a", LogIssuance}: "tenant-a/issuance",
		{"tenant-b", LogIssuance}: "tenant-b/issuance",
	}, v.origins)
}

// TestRequired_UnsupportedKeyFails checks that the appender Required returns
// fails, and calls the node for nothing, for a CA key that Append skips,
// even when the log already exists.
func TestRequired_UnsupportedKeyFails(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fv := &fakeVlog{exists: map[string]bool{LogImageSigning: true}}
	node := NewNodeAppender(fakeClient{v: fv}, NodeAppenderConfig{
		Tenant: "system", Keys: NewHeadSignerProvider(fixedCA(newTestCA(t, "log-ca", key))),
	})
	require.NoError(t, node.Append(context.Background(), LogImageSigning, []byte("e")))

	err = Required(node).Append(context.Background(), LogImageSigning, []byte("e"))
	var unsupported *UnsupportedKeyError
	require.ErrorAs(t, err, &unsupported)
	require.Equal(t, "log-ca", unsupported.CA)
	require.Empty(t, fv.ctxVals, "the node is not called")
}

// TestRequired_SupportedKeyAppends checks that Required keeps a working
// appender working: it creates the log and appends, and leaves an appender
// that never skips as it is.
func TestRequired_SupportedKeyAppends(t *testing.T) {
	fv := &fakeVlog{exists: map[string]bool{}}
	node := NewNodeAppender(fakeClient{v: fv}, NodeAppenderConfig{Tenant: "system", Keys: newBoundProvider(t)})
	require.NoError(t, Required(node).Append(context.Background(), LogCeremony, []byte("e")))
	require.Len(t, fv.created, 1)
	require.Len(t, fv.appended, 1)

	other := &recordingAppender{}
	require.Same(t, other, Required(other))
	require.Nil(t, Required(nil))
}
