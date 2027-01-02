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

package server

import (
	"crypto"
	"crypto/x509"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	clustercapkg "github.com/jeremyhahn/go-xkms/pkg/trust/clusterca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newClusterTLSServer returns a cluster-ACME server that serves TLS from its
// CA, with a node-local software backend the cluster CA does not use.
func newClusterTLSServer(t *testing.T) *Server {
	t.Helper()
	s := newMinimalServer(t, &config.Config{
		Datastore: config.DatastoreConfig{Engine: "memory", Path: t.TempDir()},
		TLS:       config.TLSConfig{Enabled: true, ServerCN: "test-cn", IncludeLocalhostSANs: true},
		CA: &ca.MultiIdentityCAConfig{
			DefaultValidityDays: ca.DefaultCertValidityDays,
			Identity: []ca.Identity{{
				IsRoot:  true,
				Valid:   1,
				Subject: ca.Subject{CommonName: "Cluster Test CA"},
				Keys: []*types.KeyConfig{{
					KeyAlgorithm: types.AlgorithmECDSA,
					ECCConfig:    &types.ECCConfig{Curve: types.CurveP256},
				}},
			}},
		},
		Cluster: config.ClusterConfig{
			RaftEnrollment: config.RaftEnrollmentConfig{CAKeyProtection: "none"},
		},
	})
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	local, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	s.backends = map[string]xkms.Backend{string(types.StoreSoftware): local}
	s.clusterCAKeyStrategy, err = clustercapkg.NewKeyStrategy(clustercapkg.KeyStrategyBarrier)
	require.NoError(t, err)
	return s
}

// TestInitializeCA_ClusterRestartKeepsTLSServerCert requires every start of a
// cluster node, and of the next node, to serve the TLS server certificate the
// first start issued. The cluster CA reads it from its own replicated
// keystore, so that is where the server has to put it.
func TestInitializeCA_ClusterRestartKeepsTLSServerCert(t *testing.T) {
	first := newClusterTLSServer(t)
	openInMemoryDatastore(t, first)
	require.NoError(t, first.initializeCA())
	issued, err := first.loadCATLSServerCert()
	require.NoError(t, err)

	for range 2 {
		again := newClusterTLSServer(t)
		again.datastore.Store(first.datastore.Load())
		again.setSharedStorage(first.sharedStorage())
		again.caIssuanceLogOverride = first.caIssuanceLogOverride
		require.NoError(t, again.initializeCA())

		served, err := again.loadCATLSServerCert()
		require.NoError(t, err)
		require.Equal(t, issued.Certificate, served.Certificate, "the certificate is kept, not issued again")
		stored, err := again.ca.CertStore().GetCertificate("test-cn")
		require.NoError(t, err)
		require.Equal(t, issued.Certificate[0], stored.Raw)
	}
}

// TestInitializeCA_KeepsOperatorTLSServerCert requires a start to keep the
// certificate of a key an operator made for the server with the algorithm of
// the CA's key: a software key is found under its own algorithm alone.
func TestInitializeCA_KeepsOperatorTLSServerCert(t *testing.T) {
	newRSAServer := func() *Server {
		s := newClusterTLSServer(t)
		s.config.CA.Identity[0].Keys[0] = &types.KeyConfig{
			KeyAlgorithm: types.AlgorithmRSA,
			RSAConfig:    &types.RSAConfig{KeySize: 2048},
		}
		return s
	}
	first := newRSAServer()
	first.config.TLS.Enabled = false
	openInMemoryDatastore(t, first)
	require.NoError(t, first.initializeCA())

	dns, ips := first.serverCertSANs("test-cn", false)
	sans := &ca.SubjectAlternativeNames{DNS: dns}
	for _, ip := range ips {
		sans.IPs = append(sans.IPs, ip.String())
	}
	made, err := first.ca.IssueCertificateWithProfile(t.Context(), &ca.CertificateRequest{
		Subject:  ca.Subject{CommonName: "test-cn"},
		SANS:     sans,
		Valid:    1,
		TenantID: qrdbsdk.SystemTenantID,
		KeyAttributes: &types.KeyAttributes{
			CN:            "test-cn",
			KeyAlgorithm:  x509.RSA,
			StoreType:     types.StoreSoftware,
			KeyType:       types.KeyTypeTLS,
			RSAAttributes: &types.RSAAttributes{KeySize: 2048},
			Hash:          crypto.SHA256,
		},
	}, "server")
	require.NoError(t, err)

	again := newRSAServer()
	again.datastore.Store(first.datastore.Load())
	again.setSharedStorage(first.sharedStorage())
	again.caIssuanceLogOverride = first.caIssuanceLogOverride
	require.NoError(t, again.initializeCA())

	stored, err := again.ca.CertStore().GetCertificate("test-cn")
	require.NoError(t, err)
	require.Equal(t, made.Certificate.Raw, stored.Raw, "the operator's certificate is kept")
	served, err := again.loadCATLSServerCert()
	require.NoError(t, err)
	require.Equal(t, made.Certificate.Raw, served.Certificate[0])
	require.True(t, tlsKeyMatchesLeaf(served), "it is served with its own key")
	_, err = again.ca.KeyStore().GetKey(t.Context(), tlsServerKeyAttributes("test-cn"))
	require.ErrorIs(t, err, backendpkg.ErrKeyNotFound, "no second key is made")
}

// TestPresentsSANs requires a repeated name to change nothing and a missing
// or an additional one to count, a repeated name in its place included.
func TestPresentsSANs(t *testing.T) {
	v4, v6 := net.ParseIP("127.0.0.1"), net.ParseIP("::1")
	for name, tc := range map[string]struct {
		dns  []string
		ips  []net.IP
		want bool
	}{
		"each once":               {dns: []string{"b", "a"}, ips: []net.IP{v6, v4}, want: true},
		"each twice":              {dns: []string{"a", "b", "a", "b"}, ips: []net.IP{v4, v6, v4.To4(), v6}, want: true},
		"name missing":            {dns: []string{"a"}, ips: []net.IP{v4, v6}},
		"name repeated for other": {dns: []string{"a", "a"}, ips: []net.IP{v4, v6}},
		"name additional":         {dns: []string{"a", "b", "c"}, ips: []net.IP{v4, v6}},
		"address missing":         {dns: []string{"a", "b"}, ips: []net.IP{v4}},
		"address repeated":        {dns: []string{"a", "b"}, ips: []net.IP{v4, v4}},
		"address additional":      {dns: []string{"a", "b"}, ips: []net.IP{v4, v6, net.ParseIP("10.0.0.5")}},
	} {
		t.Run(name, func(t *testing.T) {
			cert := &x509.Certificate{DNSNames: tc.dns, IPAddresses: tc.ips}
			require.Equal(t, tc.want, presentsSANs(cert, []string{"a", "b"}, []net.IP{v4, v6}))
		})
	}
}
