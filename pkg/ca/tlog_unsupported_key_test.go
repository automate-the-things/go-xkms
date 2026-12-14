package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"testing"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// countingVlog is a node verifiable-log client that records every call; no
// log exists, so an append the node is asked for fails.
type countingVlog struct {
	transport.VlogClient
	creates, appends int
}

func (v *countingVlog) VlogCreate(context.Context, *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	v.creates++
	return &vlogwire.CreateResult{}, nil
}

func (v *countingVlog) VlogAppend(context.Context, *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	v.appends++
	return nil, &tlog.LogNotFoundError{}
}

type countingVlogClient struct{ v *countingVlog }

func (c countingVlogClient) Vlog() transport.VlogClient { return c.v }

// newKeyedTlogHierarchyCA is a root and intermediate CA whose keys are keys,
// logging through appender.
func newKeyedTlogHierarchyCA(t *testing.T, keys []*types.KeyConfig, appender tlog.Appender) *CA {
	t.Helper()
	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Tlog Root CA"
	config.Identity[0].Subject.Organization = "Test Organization"
	config.Identity[0].Keys = keys
	config.Identity[0].Keys[0].KeyType = "CA"
	inter := config.Identity[0]
	inter.Keys = append(inter.Keys[:0:0], inter.Keys...)
	inter.Subject.CommonName = "Tlog Intermediate CA"
	config.Identity = append(config.Identity, inter)
	config.SelectedCA = 1
	iface, err := NewHierarchicalCA(&MultiIdentityParams{
		Config:          config,
		KeyStore:        backend,
		BackendForStore: singleBackendFactory(backend),
		RevocationStore: storage.NewMemory(),
		CertStore:       cs,
		TransparencyLog: appender,
	})
	require.NoError(t, err)
	return iface.(*CA)
}

// TestTlogHook_UnsupportedCAKeyKeepsIssuingWhenOptedOut checks that, with the
// operator's explicit opt-out, a CA whose key no log checkpoint can be signed
// with (RSA, ECDSA P-384) keeps issuing on the node appender: the CA-certificate entries deferred while the head signer was
// unbound drain, and end-entity and subordinate issuance succeed without a
// log write.
func TestTlogHook_UnsupportedCAKeyKeepsIssuingWhenOptedOut(t *testing.T) {
	for name, keys := range map[string]func() []*types.KeyConfig{
		"RSA": func() []*types.KeyConfig {
			return []*types.KeyConfig{{
				KeyAlgorithm:       types.AlgorithmRSA,
				Hash:               types.HashSHA256,
				SignatureAlgorithm: types.SigSHA256WithRSA,
				StoreType:          types.StoreSoftware,
				RSAConfig:          &types.RSAConfig{KeySize: 2048},
			}}
		},
		"ECDSA P-384": func() []*types.KeyConfig {
			return []*types.KeyConfig{{
				KeyAlgorithm:       types.AlgorithmECDSA,
				Hash:               types.HashSHA384,
				SignatureAlgorithm: types.SigECDSAWithSHA384,
				StoreType:          types.StoreSoftware,
				ECCConfig:          &types.ECCConfig{Curve: types.CurveP384},
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			vl := &countingVlog{}
			provider := tlog.NewHeadSignerProvider()
			appender := tlog.NewNodeAppender(countingVlogClient{v: vl}, tlog.NodeAppenderConfig{Tenant: "system", Keys: provider, AllowUnsupportedKey: true})
			c := newKeyedTlogHierarchyCA(t, keys(), appender)

			// The head signer is bound only once the CA is built, as the
			// server does: the CA certificates' entries are deferred.
			require.NoError(t, c.Init(ctx))
			require.Equal(t, 2, deferredIssuanceCount(t, c), "root and intermediate entries wait for the log")
			require.NoError(t, provider.Bind(c))
			_, err := provider.KeyType(ctx)
			require.True(t, tlog.IsUnsupportedKey(err), "the CA key cannot sign a checkpoint: %v", err)
			creates, appends := vl.creates, vl.appends

			_, err = c.SignCSR(ctx, tlogCSR(t, "leaf.example.com"), &SignOptions{TenantID: "acme"})
			require.NoError(t, err, "end-entity issuance goes on")
			require.Zero(t, deferredIssuanceCount(t, c), "the deferred entries drain")

			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			_, err = c.IssueSubordinateCA(ctx, &SubordinateCARequest{
				Subject:         pkix.Name{CommonName: "Tlog Subordinate"},
				PublicKey:       k.Public(),
				NameConstraints: &NameConstraints{Critical: true, PermittedURIDomains: []string{"acme"}},
			})
			require.NoError(t, err, "subordinate issuance goes on")

			_, err = c.SignCSR(ctx, tlogCSR(t, "second.example.com"), &SignOptions{TenantID: "acme"})
			require.NoError(t, err)
			require.Equal(t, creates, vl.creates, "no log is created for the key")
			require.Equal(t, appends, vl.appends, "nothing is appended for the key")
		})
	}
}

// TestTlogHook_UnsupportedCAKeyFailsClosed checks that, without the opt-out,
// a CA whose key no log checkpoint can be signed with issues nothing: the
// issuance fails with the unsupported-key error and the node is not written.
func TestTlogHook_UnsupportedCAKeyFailsClosed(t *testing.T) {
	ctx := context.Background()
	vl := &countingVlog{}
	provider := tlog.NewHeadSignerProvider()
	appender := tlog.NewNodeAppender(countingVlogClient{v: vl}, tlog.NodeAppenderConfig{Tenant: "system", Keys: provider})
	c := newKeyedTlogHierarchyCA(t, []*types.KeyConfig{{
		KeyAlgorithm:       types.AlgorithmECDSA,
		Hash:               types.HashSHA384,
		SignatureAlgorithm: types.SigECDSAWithSHA384,
		StoreType:          types.StoreSoftware,
		ECCConfig:          &types.ECCConfig{Curve: types.CurveP384},
	}}, appender)
	require.NoError(t, c.Init(ctx))
	require.NoError(t, provider.Bind(c))
	creates, appends := vl.creates, vl.appends

	_, err := c.SignCSR(ctx, tlogCSR(t, "leaf.example.com"), &SignOptions{TenantID: "acme"})
	require.Error(t, err, "issuance must not go on unlogged")
	require.True(t, tlog.IsUnsupportedKey(err), "the unsupported key fails the issuance: %v", err)
	require.Equal(t, creates, vl.creates, "no log is created for the key")
	require.Equal(t, appends, vl.appends, "nothing is appended for the key")
}

func deferredIssuanceCount(t *testing.T, c *CA) int {
	t.Helper()
	n := 0
	require.NoError(t, c.revocationStore.Scan(context.Background(), deferredIssuanceKeyPrefix, func(string, []byte) error {
		n++
		return nil
	}))
	return n
}
