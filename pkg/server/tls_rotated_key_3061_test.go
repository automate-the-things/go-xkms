// Copyright (c) 2026 Jeremy Hahn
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
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// presentedCert3061 returns the certificate a TLS client gets from s, after a
// handshake that verifies it against the CA of s.
func presentedCert3061(t *testing.T, s *Server) *x509.Certificate {
	t.Helper()
	serverConfig, err := s.buildTLSConfig()
	require.NoError(t, err)
	root, err := s.ca.CACertificate()
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)

	clientConn, serverConn := net.Pipe()
	client := tls.Client(clientConn, &tls.Config{RootCAs: roots, ServerName: "test-cn", MinVersion: tls.VersionTLS13})
	server := tls.Server(serverConn, serverConfig)
	// net.Pipe has no buffer, so the server's session tickets need a reader:
	// the client closes its end instead, once its own handshake is done.
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.HandshakeContext(t.Context())
	}()
	err = client.HandshakeContext(t.Context())
	_ = clientConn.Close()
	<-served
	_ = serverConn.Close()
	require.NoError(t, err)
	return client.ConnectionState().PeerCertificates[0]
}

// requireFollowsKeyRotation requires a server that keeps its keys in backend,
// under the name storeType, to present a certificate for the current version
// of its TLS key after the service rotated the key and the server started
// again, and to keep that certificate at later starts.
func requireFollowsKeyRotation(t *testing.T, storeType types.StoreType, backend xkms.Backend) {
	t.Helper()
	var first *Server
	start := func() *Server {
		s := newClusterTLSServer(t)
		s.clusterCAKeyStrategy = nil
		s.config.CA.Identity[0].Keys[0].StoreType = storeType
		s.backends = map[string]xkms.Backend{string(storeType): backend}
		if first == nil {
			first = s
			openInMemoryDatastore(t, s)
			require.NoError(t, s.initializeKeyVersionStore())
		} else {
			s.datastore.Store(first.datastore.Load())
			s.setSharedStorage(first.sharedStorage())
			s.caIssuanceLogOverride = first.caIssuanceLogOverride
			s.keyVersions = first.keyVersions
		}
		require.NoError(t, s.initializeCA())
		return s
	}

	running := start()
	service, err := xkms.NewService(&xkms.ServiceConfig{Backends: running.backends, DefaultBackend: string(storeType)})
	require.NoError(t, err)
	service.SetKeyVersionStore(running.keyVersions)

	before := presentedCert3061(t, running)
	for version := uint32(2); version <= 3; version++ {
		rotated, err := service.RotateKey(t.Context(), &transport.RotateKeyRequest{Backend: string(storeType), KeyID: "test-cn"})
		require.NoError(t, err)
		require.True(t, rotated.CertificateReissueRequired)
		block, _ := pem.Decode([]byte(rotated.PublicKeyPEM))
		require.NotNil(t, block)
		current, err := x509.ParsePKIXPublicKey(block.Bytes)
		require.NoError(t, err)
		require.Equal(t, before.Raw, presentedCert3061(t, running).Raw,
			"a server that runs stays on the version it started with")

		running = start()
		after := presentedCert3061(t, running)
		require.Equal(t, current, after.PublicKey, "the certificate is for version %d", version)
		require.Equal(t, "test-cn", after.Subject.CommonName)
		signer, err := backend.Signer(t.Context(), tlsServerKeyAttributes(keyversion.Name("test-cn", version)))
		require.NoError(t, err)
		require.Equal(t, current, signer.Public())

		running = start()
		require.Equal(t, after.Raw, presentedCert3061(t, running).Raw, "the certificate is kept, not issued again")
		before = after
	}
}

func TestTLSServerCert_FollowsKeyRotation(t *testing.T) {
	requireFollowsKeyRotation(t, types.StoreSoftware, newClusterTLSServer(t).backends[string(types.StoreSoftware)])
}

// TestEnsureTLSServerCert_UnreadableKeyVersion requires a start to fail when
// it cannot tell which version of the TLS key is current, and to issue
// nothing: the certificate would be for a version that may be retired.
func TestEnsureTLSServerCert_UnreadableKeyVersion(t *testing.T) {
	s, issuer := newRemoteKeyServer(t)
	openInMemoryDatastore(t, s)
	require.NoError(t, s.initializeKeyVersionStore())
	require.NoError(t, s.datastore.Load().Close())

	err := s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
	var storeErr *keyversion.StoreError
	require.True(t, errors.As(err, &storeErr), "got: %v", err)
	require.Nil(t, issuer.stored)
}
