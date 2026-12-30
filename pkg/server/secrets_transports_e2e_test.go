package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// inProcess names HostNode.Secrets beside the protocols of OpenSecrets.
const inProcess xkmssdk.Protocol = "in process"

// secretsProtocols are the ways to the secrets service.
var secretsProtocols = []xkmssdk.Protocol{
	xkmssdk.ProtocolREST, xkmssdk.ProtocolGRPC, xkmssdk.ProtocolUnix, xkmssdk.ProtocolMCP, inProcess,
}

// secretsNode is an xkmsd with every listener on that takes client
// certificates.
type secretsNode struct {
	server *Server
	cfg    *config.Config
	caFile string
}

// startSecretsServer starts a secretsNode.
func startSecretsServer(t *testing.T) *secretsNode {
	t.Helper()
	server, cfg, caFile := startGateTestServerWith(t, func(cfg *config.Config) { cfg.TLS.ClientAuth = "verify" })
	return &secretsNode{server: server, cfg: cfg, caFile: caFile}
}

// address returns where the node serves a protocol.
func (n *secretsNode) address(protocol xkmssdk.Protocol) string {
	switch protocol {
	case xkmssdk.ProtocolREST:
		return fmt.Sprintf("localhost:%d", n.cfg.Server.RESTPort)
	case xkmssdk.ProtocolGRPC:
		return fmt.Sprintf("localhost:%d", n.cfg.Server.GRPCPort)
	case xkmssdk.ProtocolMCP:
		return fmt.Sprintf("localhost:%d", n.cfg.Server.MCPPort)
	default:
		return n.cfg.Unix.SocketPath
	}
}

// roots returns the CA the node's own certificate chains to.
func (n *secretsNode) roots(t *testing.T) *x509.CertPool {
	t.Helper()
	bundle, err := os.ReadFile(n.caFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(bundle))
	return pool
}

// secretsUser is a user of a tenant and the login certificate go-qrdb issued
// it.
type secretsUser struct {
	node *secretsNode
	cert tls.Certificate
	ca   *x509.Certificate
}

// user creates a user that holds a built-in role of tenant.
func (n *secretsNode) user(ctx context.Context, t *testing.T, tenant, name, role string) *secretsUser {
	t.Helper()
	createGateTenantUser(ctx, t, n.server, tenant, name, role)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	require.NoError(t, err)
	admin := qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(ctx, tenant),
		e2eServicePrincipal(t, "cert-admin-"+tenant, tenant, []string{
			string(qrdbsdk.PermissionUsersRead), string(qrdbsdk.PermissionUsersUpdate), string(permCertsIssue),
		}))
	issued, err := n.server.qrdbNode.Client().Certs().IssueCert(admin, &qrdbtransport.IssueCertRequest{
		Username: name,
		CSRPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(issued.CertPEM))
	require.NotNil(t, block)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(tenantLoginCADER(t, n.server, tenant))
	require.NoError(t, err)
	return &secretsUser{node: n, ca: ca, cert: tls.Certificate{
		Certificate: [][]byte{leaf.Raw, ca.Raw}, PrivateKey: key, Leaf: leaf,
	}}
}

// secretsVerbs are the verbs every way to the service answers.
type secretsVerbs interface {
	xkmssdk.SecretsClient
	xkmssdk.SecretsLifecycleClient
}

// open connects the user over a protocol, known to the node by its login
// certificate. The context carries the user in process.
func (u *secretsUser) open(ctx context.Context, t *testing.T, protocol xkmssdk.Protocol) (context.Context, secretsVerbs) {
	t.Helper()
	if protocol == inProcess {
		id, err := authenticateCert(t, u.node.server, u.cert.Leaf, u.ca)
		require.NoError(t, err)
		s := u.node.server
		host := &HostNode{Server: s, Node: s.qrdbNode, Client: s.QRDBClient(), Datastore: s.Datastore(), Module: s.xkmsModule}
		return qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(ctx, id.TenantID), id), host.Secrets()
	}
	conn := openSecrets(ctx, t, &xkmssdk.BackendConfig{
		Protocol: protocol,
		Address:  u.node.address(protocol),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: u.node.roots(t), ServerName: "localhost",
			Certificates: []tls.Certificate{u.cert},
		},
	})
	return ctx, conn
}

// openSecrets connects, waiting for a listener that is still starting.
func openSecrets(ctx context.Context, t *testing.T, cfg *xkmssdk.BackendConfig) xkmssdk.SecretsConn {
	t.Helper()
	var conn xkmssdk.SecretsConn
	var err error
	assert.Eventually(t, func() bool {
		conn, err = xkmssdk.OpenSecrets(ctx, cfg)
		return err == nil
	}, 10*time.Second, 100*time.Millisecond)
	require.NoError(t, err, "%s", cfg.Protocol)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	return conn
}

// requireSecret requires a read to answer want.
func requireSecret(t *testing.T, want []byte, value *xkmssdk.SecretsBuffer, err error) {
	t.Helper()
	require.NoError(t, err)
	defer value.Destroy()
	same, err := value.EqualBytes(want)
	require.NoError(t, err)
	require.True(t, same, "another value than the one stored")
}

// requireNoSecret requires a read to be refused for the reason want. Only
// the reason's text crosses every transport.
func requireNoSecret(t *testing.T, want error, value *xkmssdk.SecretsBuffer, err error) {
	t.Helper()
	if value != nil {
		value.Destroy()
	}
	require.ErrorContains(t, err, want.Error())
}

func readVersion(name string, version uint64) *xkmssdk.SecretsRetrieveVersionRequest {
	return &xkmssdk.SecretsRetrieveVersionRequest{Name: name, Version: version}
}

// TestSecretsOnEveryTransport calls every verb over every transport and in
// process: each answers the same.
func TestSecretsOnEveryTransport(t *testing.T) {
	node := startSecretsServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	createGateTenant(ctx, t, node.server, "round-trip", true)
	holder := node.user(ctx, t, "round-trip", "holder", qrdbsdk.RoleNameAdmin)

	for i, protocol := range secretsProtocols {
		t.Run(string(protocol), func(t *testing.T) {
			ctx, secrets := holder.open(ctx, t, protocol)
			name := fmt.Sprintf("app/db-password-%d", i)
			// Not text, so an encoding that is not byte for byte shows.
			first, second := []byte{0x00, 0xff, '\n', 0x80, byte(i)}, []byte("second")
			third := bytes.Repeat([]byte{0xc3}, 4096)

			// put, get
			require.NoError(t, secrets.CredentialStore(ctx, name, first))
			value, err := secrets.CredentialRetrieveBuffer(ctx, name)
			requireSecret(t, first, value, err)

			// rotate, get a version, versions
			rotated, err := secrets.CredentialRotate(ctx, &xkmssdk.SecretsRotateRequest{Name: name, NewValue: second, GracePeriodSeconds: 3600})
			require.NoError(t, err)
			require.Equal(t, rotated.PreviousVersion+1, rotated.NewVersion)
			value, err = secrets.CredentialRetrieveBuffer(ctx, name)
			requireSecret(t, second, value, err)
			value, err = secrets.CredentialRetrieveVersionBuffer(ctx, readVersion(name, rotated.PreviousVersion))
			requireSecret(t, first, value, err)
			versions, err := secrets.CredentialListVersions(ctx, &xkmssdk.SecretsListVersionsRequest{Name: name})
			require.NoError(t, err)
			current := map[uint64]bool{}
			for _, version := range versions.Versions {
				current[version.Version] = version.IsCurrent
			}
			require.Equal(t, map[uint64]bool{rotated.PreviousVersion: false, rotated.NewVersion: true}, current)

			// list, strategy, conflicts, expired versions
			list, err := secrets.CredentialList(ctx, &xkmssdk.SecretsListRequest{})
			require.NoError(t, err)
			require.Contains(t, list.Names, name)
			strategy, err := secrets.CredentialStrategy(ctx)
			require.NoError(t, err)
			require.NotEmpty(t, strategy.Strategy)
			conflicts, err := secrets.CredentialMigrationConflicts(ctx)
			require.NoError(t, err)
			require.Empty(t, conflicts.Conflicts)
			err = secrets.CredentialResolveMigrationConflict(ctx, &xkmssdk.SecretsResolveMigrationConflictRequest{
				Name: name, Resolution: string(xkmssdk.SecretsMigrationDiscard),
			})
			require.ErrorContains(t, err, "not found")
			reaped, err := secrets.CredentialGCExpired(ctx, &xkmssdk.SecretsGCRequest{Name: name})
			require.NoError(t, err)
			require.Zero(t, reaped.Reaped, "a version in its grace period stays")

			// metadata, describe
			metadata := map[string]string{"owner": "billing"}
			require.NoError(t, secrets.CredentialSetMetadata(ctx, &xkmssdk.SecretsSetMetadataRequest{Name: name, Metadata: metadata}))
			state, err := secrets.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
			require.NoError(t, err)
			require.Equal(t, rotated.NewVersion, state.CurrentVersion)
			require.Equal(t, metadata, state.Metadata)
			require.Nil(t, state.DeletedAt)

			// rotation policy
			policy := xkmssdk.SecretsSetRotationPolicyRequest{Name: name, Enabled: true, Interval: "720h0m0s", RetainVersions: 2}
			require.NoError(t, secrets.CredentialSetRotationPolicy(ctx, &policy))
			got, err := secrets.CredentialRotationPolicy(ctx, name)
			require.NoError(t, err)
			require.NotEmpty(t, got.NextRotation)
			require.Equal(t, policy, xkmssdk.SecretsSetRotationPolicyRequest{
				Name: got.Name, Enabled: got.Enabled, Interval: got.Interval, RetainVersions: got.RetainVersions,
			})
			require.NoError(t, secrets.CredentialSetRotationPolicy(ctx, &xkmssdk.SecretsSetRotationPolicyRequest{Name: name}))

			// delete, undelete
			require.NoError(t, secrets.CredentialSoftDelete(ctx, &xkmssdk.SecretsSoftDeleteRequest{Name: name}))
			value, err = secrets.CredentialRetrieveBuffer(ctx, name)
			requireNoSecret(t, xkmssdk.ErrSecretsDeleted, value, err)
			value, err = secrets.CredentialRetrieveVersionBuffer(ctx, readVersion(name, rotated.PreviousVersion))
			requireNoSecret(t, xkmssdk.ErrSecretsDeleted, value, err)
			state, err = secrets.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
			require.NoError(t, err)
			require.NotNil(t, state.DeletedAt)
			require.NoError(t, secrets.CredentialUndelete(ctx, &xkmssdk.SecretsUndeleteRequest{Name: name}))
			value, err = secrets.CredentialRetrieveBuffer(ctx, name)
			requireSecret(t, second, value, err)
			value, err = secrets.CredentialRetrieveVersionBuffer(ctx, readVersion(name, rotated.PreviousVersion))
			requireSecret(t, first, value, err)

			// destroy
			require.NoError(t, secrets.CredentialDestroyVersions(ctx, &xkmssdk.SecretsDestroyVersionsRequest{
				Name: name, Versions: []uint64{rotated.PreviousVersion},
			}))
			value, err = secrets.CredentialRetrieveVersionBuffer(ctx, readVersion(name, rotated.PreviousVersion))
			requireNoSecret(t, xkmssdk.ErrSecretsVersionDestroyed, value, err)
			state, err = secrets.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
			require.NoError(t, err)
			require.Equal(t, []uint64{rotated.PreviousVersion}, state.Destroyed)

			// submit writes the next version
			require.NoError(t, secrets.CredentialSubmit(ctx, &xkmssdk.SecretsSubmitRequest{Name: name, Value: third}))
			value, err = secrets.CredentialRetrieveBuffer(ctx, name)
			requireSecret(t, third, value, err)

			// purge
			require.NoError(t, secrets.CredentialDelete(ctx, name))
			value, err = secrets.CredentialRetrieveBuffer(ctx, name)
			require.Nil(t, value)
			require.ErrorContains(t, err, "not found")
			_, err = secrets.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
			require.ErrorContains(t, err, "not found")
			list, err = secrets.CredentialList(ctx, &xkmssdk.SecretsListRequest{})
			require.NoError(t, err)
			require.NotContains(t, list.Names, name)
		})
	}
}

// secretsCalls are the verbs that name a secret, and the list.
func secretsCalls(name string) map[string]func(context.Context, secretsVerbs) error {
	read := func(value *xkmssdk.SecretsBuffer, err error) error {
		if value != nil {
			value.Destroy()
		}
		return err
	}
	return map[string]func(context.Context, secretsVerbs) error{
		"store": func(ctx context.Context, s secretsVerbs) error {
			return s.CredentialStore(ctx, name, []byte("overwritten"))
		},
		"submit": func(ctx context.Context, s secretsVerbs) error {
			return s.CredentialSubmit(ctx, &xkmssdk.SecretsSubmitRequest{Name: name, Value: []byte("overwritten")})
		},
		"list": func(ctx context.Context, s secretsVerbs) error {
			_, err := s.CredentialList(ctx, &xkmssdk.SecretsListRequest{})
			return err
		},
		"read": func(ctx context.Context, s secretsVerbs) error { return read(s.CredentialRetrieveBuffer(ctx, name)) },
		"read version": func(ctx context.Context, s secretsVerbs) error {
			return read(s.CredentialRetrieveVersionBuffer(ctx, readVersion(name, 1)))
		},
		"list versions": func(ctx context.Context, s secretsVerbs) error {
			_, err := s.CredentialListVersions(ctx, &xkmssdk.SecretsListVersionsRequest{Name: name})
			return err
		},
		"describe": func(ctx context.Context, s secretsVerbs) error {
			_, err := s.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
			return err
		},
		"set metadata": func(ctx context.Context, s secretsVerbs) error {
			return s.CredentialSetMetadata(ctx, &xkmssdk.SecretsSetMetadataRequest{Name: name, Metadata: map[string]string{"a": "b"}})
		},
		"rotate": func(ctx context.Context, s secretsVerbs) error {
			_, err := s.CredentialRotate(ctx, &xkmssdk.SecretsRotateRequest{Name: name, NewValue: []byte("overwritten")})
			return err
		},
		"set rotation policy": func(ctx context.Context, s secretsVerbs) error {
			return s.CredentialSetRotationPolicy(ctx, &xkmssdk.SecretsSetRotationPolicyRequest{Name: name})
		},
		"rotation policy": func(ctx context.Context, s secretsVerbs) error {
			_, err := s.CredentialRotationPolicy(ctx, name)
			return err
		},
		"collect": func(ctx context.Context, s secretsVerbs) error {
			_, err := s.CredentialGCExpired(ctx, &xkmssdk.SecretsGCRequest{Name: name})
			return err
		},
		"soft delete": func(ctx context.Context, s secretsVerbs) error {
			return s.CredentialSoftDelete(ctx, &xkmssdk.SecretsSoftDeleteRequest{Name: name})
		},
		"undelete": func(ctx context.Context, s secretsVerbs) error {
			return s.CredentialUndelete(ctx, &xkmssdk.SecretsUndeleteRequest{Name: name})
		},
		"destroy": func(ctx context.Context, s secretsVerbs) error {
			return s.CredentialDestroyVersions(ctx, &xkmssdk.SecretsDestroyVersionsRequest{Name: name})
		},
		"delete": func(ctx context.Context, s secretsVerbs) error { return s.CredentialDelete(ctx, name) },
	}
}

// TestSecretsOnEveryTransport_TenantsApart holds every permission in tenant
// B and calls every verb with the name of a secret of tenant A.
func TestSecretsOnEveryTransport_TenantsApart(t *testing.T) {
	node := startSecretsServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	createGateTenant(ctx, t, node.server, "tenant-a", true)
	createGateTenant(ctx, t, node.server, "tenant-b", true)
	a := node.user(ctx, t, "tenant-a", "holder", qrdbsdk.RoleNameAdmin)
	b := node.user(ctx, t, "tenant-b", "holder", qrdbsdk.RoleNameAdmin)

	ofA, secretsOfA := a.open(ctx, t, inProcess)
	for i, protocol := range secretsProtocols {
		t.Run(string(protocol), func(t *testing.T) {
			ofB, secretsOfB := b.open(ctx, t, protocol)
			name := fmt.Sprintf("of-a-%d", i)
			require.NoError(t, secretsOfA.CredentialStore(ofA, name, []byte("of A")))
			before, err := secretsOfA.CredentialDescribe(ofA, &xkmssdk.SecretsDescribeRequest{Name: name})
			require.NoError(t, err)

			// Tenant B has no secret of that name, so there is nothing for it
			// to read.
			calls := secretsCalls(name)
			for _, verb := range []string{"read", "read version", "list versions", "describe", "rotation policy"} {
				require.ErrorContains(t, calls[verb](ofB, secretsOfB), "not found", "%s", verb)
			}
			list, err := secretsOfB.CredentialList(ofB, &xkmssdk.SecretsListRequest{})
			require.NoError(t, err)
			require.NotContains(t, list.Names, name)

			// Whatever a verb answers tenant B, it works on B's own secret.
			for verb, call := range calls {
				_ = call(ofB, secretsOfB)
				value, err := secretsOfA.CredentialRetrieveBuffer(ofA, name)
				requireSecret(t, []byte("of A"), value, err)
				after, err := secretsOfA.CredentialDescribe(ofA, &xkmssdk.SecretsDescribeRequest{Name: name})
				require.NoError(t, err)
				require.Equal(t, before, after, "%s of tenant B changed the secret of tenant A", verb)
			}
		})
	}
}

// TestSecretsOnEveryTransport_RefusedWithoutThePermission calls every verb
// as a user of the secret's own tenant whose role grants none of them.
func TestSecretsOnEveryTransport_RefusedWithoutThePermission(t *testing.T) {
	node := startSecretsServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	createGateTenant(ctx, t, node.server, "refusals", true)
	holder := node.user(ctx, t, "refusals", "holder", qrdbsdk.RoleNameAdmin)
	other := node.user(ctx, t, "refusals", "other", qrdbsdk.RoleNameUser)

	held, secrets := holder.open(ctx, t, inProcess)
	require.NoError(t, secrets.CredentialStore(held, "guarded", []byte("kept")))
	for _, protocol := range secretsProtocols {
		t.Run(string(protocol), func(t *testing.T) {
			ctx, refused := other.open(ctx, t, protocol)
			for verb, call := range secretsCalls("guarded") {
				assert.ErrorContains(t, call(ctx, refused), "permission denied", "%s", verb)
			}
			value, err := secrets.CredentialRetrieveBuffer(held, "guarded")
			requireSecret(t, []byte("kept"), value, err)
		})
	}
}

// TestSecretsOnEveryTransport_DestroyedVersionStaysGone destroys a version
// over each transport and looks for it over all of them, after an undelete
// and a new version too.
func TestSecretsOnEveryTransport_DestroyedVersionStaysGone(t *testing.T) {
	node := startSecretsServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	createGateTenant(ctx, t, node.server, "destroyed", true)
	holder := node.user(ctx, t, "destroyed", "holder", qrdbsdk.RoleNameAdmin)

	type way struct {
		ctx     context.Context
		secrets secretsVerbs
	}
	ways := map[xkmssdk.Protocol]way{}
	for _, protocol := range secretsProtocols {
		ctx, secrets := holder.open(ctx, t, protocol)
		ways[protocol] = way{ctx, secrets}
	}
	for i, protocol := range secretsProtocols {
		t.Run(string(protocol), func(t *testing.T) {
			ctx, secrets := ways[protocol].ctx, ways[protocol].secrets
			name := fmt.Sprintf("destroyed-%d", i)
			require.NoError(t, secrets.CredentialStore(ctx, name, []byte("one")))
			rotated, err := secrets.CredentialRotate(ctx, &xkmssdk.SecretsRotateRequest{Name: name, NewValue: []byte("two"), GracePeriodSeconds: 3600})
			require.NoError(t, err)
			gone := rotated.PreviousVersion

			requireGone := func(when string) {
				t.Helper()
				for reader, over := range ways {
					t.Logf("%s, read over %s", when, reader)
					value, err := over.secrets.CredentialRetrieveVersionBuffer(over.ctx, readVersion(name, gone))
					requireNoSecret(t, xkmssdk.ErrSecretsVersionDestroyed, value, err)
				}
			}
			require.NoError(t, secrets.CredentialDestroyVersions(ctx, &xkmssdk.SecretsDestroyVersionsRequest{Name: name, Versions: []uint64{gone}}))
			requireGone("destroyed")

			// An undelete answers for the whole secret, not for a version.
			require.NoError(t, secrets.CredentialSoftDelete(ctx, &xkmssdk.SecretsSoftDeleteRequest{Name: name}))
			require.NoError(t, secrets.CredentialUndelete(ctx, &xkmssdk.SecretsUndeleteRequest{Name: name}))
			requireGone("deleted and undeleted")

			// A new version takes a new number, never the destroyed one.
			next, err := secrets.CredentialRotate(ctx, &xkmssdk.SecretsRotateRequest{Name: name, NewValue: []byte("three"), GracePeriodSeconds: 3600})
			require.NoError(t, err)
			require.Greater(t, next.NewVersion, rotated.NewVersion)
			requireGone("rotated again")
			value, err := secrets.CredentialRetrieveBuffer(ctx, name)
			requireSecret(t, []byte("three"), value, err)
		})
	}
}

// TestSecretsOnEveryTransport_SessionToken stores and reads with a session
// token. go-qrdb's REST and MCP clients carry none, so there the listener is
// asked directly.
func TestSecretsOnEveryTransport_SessionToken(t *testing.T) {
	node := startSecretsServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	createGateTenant(ctx, t, node.server, "tokens", true)
	createGateTenantUser(ctx, t, node.server, "tokens", "holder", qrdbsdk.RoleNameAdmin)
	createGateTenantUser(ctx, t, node.server, "tokens", "other", qrdbsdk.RoleNameUser)
	token := mintTestSessionJWTForTenant(t, "holder", "tokens")
	other := mintTestSessionJWTForTenant(t, "other", "tokens")

	for _, protocol := range []xkmssdk.Protocol{xkmssdk.ProtocolGRPC, xkmssdk.ProtocolUnix} {
		t.Run(string(protocol), func(t *testing.T) {
			cfg := xkmssdk.BackendConfig{Protocol: protocol, Address: node.address(protocol), JWTToken: token}
			if protocol == xkmssdk.ProtocolGRPC {
				cfg.TLSCAFile = node.caFile
			} else {
				// A socket path is no name the certificate could carry.
				server, err := tls.LoadX509KeyPair(node.cfg.TLS.CertFile, node.cfg.TLS.KeyFile)
				require.NoError(t, err)
				cfg.SPKIPin, err = xkmssdk.ComputeSPKIPin(server.Leaf)
				require.NoError(t, err)
			}
			secrets := openSecrets(ctx, t, &cfg)
			require.NoError(t, secrets.CredentialStore(ctx, "by-token", []byte("stored")))
			value, err := secrets.CredentialRetrieveBuffer(ctx, "by-token")
			requireSecret(t, []byte("stored"), value, err)

			cfg.JWTToken = other
			err = openSecrets(ctx, t, &cfg).CredentialStore(ctx, "by-token", []byte("x"))
			require.ErrorContains(t, err, "permission denied")
			cfg.JWTToken = ""
			err = openSecrets(ctx, t, &cfg).CredentialStore(ctx, "by-token", []byte("x"))
			require.ErrorContains(t, err, "unauthenticated")
		})
	}

	t.Run(string(xkmssdk.ProtocolREST), func(t *testing.T) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: node.roots(t)}}}
		defer client.CloseIdleConnections()
		read := func(bearer string) (int, []byte) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet,
				"https://"+node.address(xkmssdk.ProtocolREST)+"/v1/credentials/by-token/value", nil)
			require.NoError(t, err)
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			var answer struct {
				Value []byte `json:"value"`
			}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&answer))
			return resp.StatusCode, answer.Value
		}
		status, value := read(token)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, "stored", string(value))
		status, _ = read(other)
		require.Equal(t, http.StatusForbidden, status)
		status, _ = read("")
		require.Equal(t, http.StatusUnauthorized, status)
	})

	t.Run(string(xkmssdk.ProtocolMCP), func(t *testing.T) {
		describe := func(bearer string) (string, error) {
			client := mcptool.NewClient(&transport.Config{
				Address: node.address(xkmssdk.ProtocolMCP), TLSEnabled: true, TLSCAFile: node.caFile, JWTToken: bearer,
			})
			if err := client.Connect(ctx); err != nil {
				return "", err
			}
			defer func() { _ = client.Close() }()
			var state xkmssdk.SecretsDescribeResponse
			err := client.CallTool(ctx, "qrdb_credential_describe", json.RawMessage(`{"name":"by-token"}`), &state)
			return state.Name, err
		}
		name, err := describe(token)
		require.NoError(t, err)
		require.Equal(t, "by-token", name)
		_, err = describe(other)
		require.ErrorContains(t, err, "permission denied")
		_, err = describe("")
		require.Error(t, err)
	})
}
