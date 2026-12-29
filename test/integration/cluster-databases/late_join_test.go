//go:build integration && raft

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

package clusterdatabases

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-qrdb/pkg/auth/spiffe"
	"github.com/jeremyhahn/go-qrdb/pkg/cluster/featuregate"
	"github.com/jeremyhahn/go-qrdb/pkg/clusterenroll"
	qrdbconfig "github.com/jeremyhahn/go-qrdb/pkg/config"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
)

// clusterCA is the CA of the members' Raft certificates. Its key goes to the
// stand-in that signs for a member that joins later.
type clusterCA struct {
	*qrdbdharness.CA
	keyPEM []byte
}

// newClusterCA makes the CA in dir.
func newClusterCA(t *testing.T, dir string) *clusterCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "cluster-databases raft CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile, keyFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	loaded, err := qrdbdharness.LoadCA(certFile, keyFile)
	require.NoError(t, err)
	return &clusterCA{CA: loaded, keyPEM: keyPEM}
}

// operatorRole names the service principal of the stand-in that admits a
// member. Admitting one is an operator's work, so xkmsd's own principal holds
// neither of the two permissions it takes.
const operatorRole = "cluster-databases-operator"

var registerOperator = sync.OnceFunc(func() {
	grant := append(serviceprincipal.Grant(), serviceprincipal.ClusterGrant()...)
	qrdbsdk.RegisterPermissionRoleGrant(operatorRole, append(grant, "cluster:join_token", "admin:add_member")...)
})

// operatorOption gives a stand-in the principal of operatorRole.
func operatorOption() qrdbnode.NodeOption {
	registerOperator()
	return qrdbnode.WithServicePrincipal(operatorRole)
}

// admitMember adds a fresh replica to the running cluster and returns it with
// its barrier set up and its stand-in in its place. The host is the stand-in
// that signs for joining members: go-qrdb adds a replica only once a member
// has signed its certificate request and recorded its release and features.
func admitMember(t *testing.T, host *member, members []*member, raftCA *clusterCA, jwtKey string) *member {
	t.Helper()
	ports, err := qrdbdharness.ReserveUDPPorts(1)
	require.NoError(t, err)
	id := len(members) + 1
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[0]))

	ctx, cancel := context.WithTimeout(t.Context(), startBudget)
	defer cancel()
	ctx, err = host.standIn.ServiceContext(ctx)
	require.NoError(t, err)
	cert := enrol(ctx, t, host, uint64(id), addr)
	identity, err := qrdbnode.MemberIdentityFromPEM(cert.CertPEM)
	require.NoError(t, err)
	require.NoError(t, host.standIn.Client().Cluster().AddReplica(ctx, host.cfg.Cluster.ShardID, uint64(id), addr, identity))

	m := &member{id: id, passphrase: []byte(fmt.Sprintf("barrier of member %d", id)), cert: cert}
	m.cfg = memberConfig(t, jwtKey)
	hostCluster := host.cfg.Cluster
	hostIdentity, err := qrdbnode.MemberIdentityFromPEM(host.cert.CertPEM)
	require.NoError(t, err)
	m.cfg.Cluster = config.ClusterConfig{
		Enabled:       true,
		Join:          true,
		NodeID:        uint64(id),
		ShardID:       hostCluster.ShardID,
		RaftAddress:   addr,
		ListenAddress: addr,
		Peers:         fmt.Sprintf("%s,%d=%s", hostCluster.Peers, id, addr),
		MemberIdentities: strings.Join([]string{
			hostCluster.MemberIdentities, fmt.Sprintf("%d=%s", host.id, hostIdentity)}, ","),
		RaftTLS: writeRaftFiles(t, raftCA.CA, cert),
	}
	// With the others: a member that stops last waits for a leader.
	t.Cleanup(func() { stopAll(t, append(slices.Clone(members), m)) })
	require.NoError(t, m.startStandIn(t.Context(), raftCA), "stand-in of member %d", id)
	return m
}

// enrol has the host's join listener sign the certificate of a new member.
func enrol(ctx context.Context, t *testing.T, host *member, id uint64, addr string) *qrdbdharness.KeyPair {
	t.Helper()
	minter, ok := host.standIn.Client().Admin().(qrdbtransport.ClusterJoinTokenMinter)
	require.True(t, ok)
	token, err := minter.MintJoinToken(ctx, &qrdbtransport.MintJoinTokenRequest{NodeID: addr, TTLSeconds: 60})
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	nodeURI := spiffe.NodeURI(qrdbconfig.DefaultClusterTrustDomain, addr)
	uri, err := url.Parse(nodeURI)
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "member-" + strconv.FormatUint(id, 10)},
		URIs:    []*url.URL{uri},
	}, key)
	require.NoError(t, err)
	certPEM, err := clusterenroll.JoinCSR(ctx, &clusterenroll.JoinClientOptions{
		ServerAddr:    net.JoinHostPort("127.0.0.1", strconv.Itoa(host.joinPort)),
		ServerP256Key: joinListenerKey(t, host.cfg.Datastore.Path),
		Token:         token.Token,
		ReplicaID:     id,
		Features:      featuregate.SupportedNames(),
	}, csr, nodeURI)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return &qrdbdharness.KeyPair{
		CertPEM: certPEM,
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

// joinListenerKey returns the public key a joining member pins, from the key
// the listener keeps in its data directory.
func joinListenerKey(t *testing.T, dataDir string) []byte {
	t.Helper()
	encoded, err := os.ReadFile(filepath.Join(dataDir, clusterenroll.JoinP256KeyFile))
	require.NoError(t, err)
	raw, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	require.NoError(t, err)
	key, err := ecdh.P256().NewPrivateKey(raw)
	require.NoError(t, err)
	return key.PublicKey().Bytes()
}
