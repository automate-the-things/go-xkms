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
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	initialize "github.com/jeremyhahn/go-xkms/pkg/init"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// secretsInProcess names the row of the table that is not dialled.
const secretsInProcess xkmssdk.Protocol = "in-process"

// secretsTransports are the ways a program reaches the secrets service.
var secretsTransports = []xkmssdk.Protocol{
	xkmssdk.ProtocolREST, xkmssdk.ProtocolGRPC, xkmssdk.ProtocolUnix, xkmssdk.ProtocolMCP, secretsInProcess,
}

// secretsPermissions are go-qrdb's permissions of the verbs in secretsVerbs.
var secretsPermissions = []qrdbsdk.Permission{
	qrdbsdk.PermissionCredentialsStore, qrdbsdk.PermissionCredentialsRetrieve,
	qrdbsdk.PermissionCredentialsRetrieveVersion, qrdbsdk.PermissionCredentialsList,
	qrdbsdk.PermissionCredentialsListVersions, qrdbsdk.PermissionCredentialsDelete,
	qrdbsdk.PermissionCredentialsRotate,
}

// secretsBothClients is what OpenSecrets and HostNode.Secrets both answer.
type secretsBothClients interface {
	xkmssdk.SecretsClient
	xkmssdk.SecretsLifecycleClient
}

// secretsTransportNode is xkmsd's own node with every listener on. A caller
// is a user of a tenant with a custom role, and presents a client certificate
// of the node's CA or a session token.
type secretsTransportNode struct {
	host    *HostNode
	cfg     *config.Config
	trusted *x509.CertPool
}

// secretsUser is one caller of the node.
type secretsUser struct {
	name, tenant string
	permissions  []string
	certificate  tls.Certificate
}

func startSecretsTransportNode(t *testing.T) *secretsTransportNode {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	socketDir := t.TempDir()
	require.NoError(t, os.Chmod(socketDir, 0o700))
	dataDir := t.TempDir()
	ports := reserveLoopbackPorts(t, 4)

	cfg := &config.Config{
		Server: config.ServerConfig{
			Host:     "127.0.0.1",
			RESTPort: ports.port(0),
			GRPCPort: ports.port(1),
			QUICPort: ports.port(2),
			MCPPort:  ports.port(3),
		},
		Protocols: config.ProtocolsConfig{Unix: true, REST: true, GRPC: true, MCP: true},
		Unix:      config.UnixConfig{SocketPath: filepath.Join(socketDir, "xkms.sock")},
		Logging:   config.LoggingConfig{Level: "error", Format: "json"},
		// The node's own CA issues its server certificate, and its bundle
		// joins the pool client certificates are verified against.
		TLS:       config.TLSConfig{Enabled: true, ServerCN: "localhost", IncludeLocalhostSANs: true, ClientAuth: "verify"},
		Auth:      testJWTAuthConfig(t),
		Datastore: config.DatastoreConfig{Path: dataDir},
		Barrier:   config.BarrierConfig{Enabled: true, Strategy: "none"},
		Default:   config.DefaultConfig("software"),
		Backends: config.BackendsConfig{
			Software: &config.SoftwareConfig{Enabled: true, Path: filepath.Join(dataDir, "software")},
		},
		CA: testFirstBootCAConfig(),
	}
	ports.Release(t)
	host, err := StartHostNode(HostNodeConfig{Config: cfg})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, host.Server.Shutdown()) })
	caPEM, err := os.ReadFile(filepath.Join(dataDir, unifiedBootstrapCertDir, unifiedCABundleFile))
	require.NoError(t, err)
	trust := x509.NewCertPool()
	require.True(t, trust.AppendCertsFromPEM(caPEM))
	return &secretsTransportNode{host: host, cfg: cfg, trusted: trust}
}

// user creates name in tenant with exactly permissions and binds a client
// certificate to it.
func (n *secretsTransportNode) user(t *testing.T, tenant, name string, permissions ...qrdbsdk.Permission) *secretsUser {
	t.Helper()
	ctx := context.Background()
	createCustomRoleUser(ctx, t, n.host.Server, tenant, name, permissions...)
	users := n.host.Node.Services().User
	ctx = qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
		Subject:  "seed-admin",
		TenantID: tenant,
		Roles:    []string{qrdbsdk.SystemRoleID(tenant, qrdbsdk.RoleNameAdmin)},
	}), tenant)
	record, err := users.GetUserByUsername(ctx, tenant, name)
	require.NoError(t, err)
	certPEM, keyPEM, err := initialize.NewCAAdapter(n.host.CA, n.host.Server.TrustDomain()).GenerateAdminCert(context.Background(), tenant, name)
	require.NoError(t, err, "issue the certificate of %s", name)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, err)
	u := &secretsUser{name: name, tenant: tenant, certificate: pair}
	_, err = users.AddCertBinding(ctx, record.ID, qrdbsdk.ComputeSPKIThumbprint(leaf), 0)
	require.NoError(t, err, "bind the certificate of %s", name)
	for _, p := range permissions {
		u.permissions = append(u.permissions, string(p))
	}
	return u
}

// address returns where OpenSecrets dials protocol.
func (n *secretsTransportNode) address(protocol xkmssdk.Protocol) string {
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

// trust returns a TLS configuration that trusts the node's certificate.
func (n *secretsTransportNode) trust() *tls.Config {
	return &tls.Config{RootCAs: n.trusted, MinVersion: tls.VersionTLS13}
}

func secretsDeadline(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// open dials protocol with cfg's credential and closes the client with the
// test.
func (n *secretsTransportNode) open(t *testing.T, protocol xkmssdk.Protocol, cfg xkmssdk.BackendConfig) secretsBothClients {
	t.Helper()
	cfg.Protocol = protocol
	if cfg.Address == "" {
		cfg.Address = n.address(protocol)
	}
	client, err := xkmssdk.OpenSecrets(secretsDeadline(t, 30*time.Second), &cfg)
	require.NoError(t, err, "open %s", protocol)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	return client
}

// as returns the client u uses on protocol with its certificate, and the
// context of u's calls.
func (n *secretsTransportNode) as(t *testing.T, protocol xkmssdk.Protocol, u *secretsUser) (secretsBothClients, context.Context) {
	t.Helper()
	ctx := secretsDeadline(t, 2*time.Minute)
	if protocol == secretsInProcess {
		return n.host.Secrets(), qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(ctx, u.tenant),
			e2eServicePrincipal(t, u.name, u.tenant, u.permissions))
	}
	tlsCfg := n.trust()
	tlsCfg.Certificates = []tls.Certificate{u.certificate}
	return n.open(t, protocol, xkmssdk.BackendConfig{TLSConfig: tlsCfg}), ctx
}

// secretIs fails unless value holds want, and destroys it.
func secretIs(value *xkmssdk.SecretsBuffer, err error, want string) error {
	if err != nil {
		return err
	}
	defer value.Destroy()
	same, err := value.EqualBytes([]byte(want))
	if err == nil && !same {
		err = errors.New("the secret holds another value")
	}
	return err
}

// secretsVerb is one row of the table: a verb, the permission it needs, and a
// call that checks its own answer. The rows run in order on one secret.
type secretsVerb struct {
	name       string
	permission qrdbsdk.Permission
	call       func(ctx context.Context, c secretsBothClients, name string) error
}

// secretsWant turns a false check into an error that shows what came back.
func secretsWant(ok bool, got any) error {
	if ok {
		return nil
	}
	return fmt.Errorf("unexpected answer %+v", got)
}

var secretsVerbs = []secretsVerb{
	{"put", qrdbsdk.PermissionCredentialsStore, func(ctx context.Context, c secretsBothClients, name string) error {
		return c.CredentialStore(ctx, name, []byte("one\x00\xff"))
	}},
	{"get", qrdbsdk.PermissionCredentialsRetrieve, func(ctx context.Context, c secretsBothClients, name string) error {
		value, err := c.CredentialRetrieveBuffer(ctx, name)
		return secretIs(value, err, "one\x00\xff")
	}},
	{"rotate", qrdbsdk.PermissionCredentialsRotate, func(ctx context.Context, c secretsBothClients, name string) error {
		got, err := c.CredentialRotate(ctx, &xkmssdk.SecretsRotateRequest{Name: name, NewValue: []byte("two"), GracePeriodSeconds: 3600})
		if err != nil {
			return err
		}
		return secretsWant(got.PreviousVersion == 1 && got.NewVersion == 2 && got.GraceUntilUnix > time.Now().Unix(), got)
	}},
	{"get a version", qrdbsdk.PermissionCredentialsRetrieveVersion, func(ctx context.Context, c secretsBothClients, name string) error {
		first, err := c.CredentialRetrieveVersionBuffer(ctx, &xkmssdk.SecretsRetrieveVersionRequest{Name: name, Version: 1})
		if err := secretIs(first, err, "one\x00\xff"); err != nil {
			return err
		}
		second, err := c.CredentialRetrieveVersionBuffer(ctx, &xkmssdk.SecretsRetrieveVersionRequest{Name: name, Version: 2})
		return secretIs(second, err, "two")
	}},
	{"list", qrdbsdk.PermissionCredentialsList, func(ctx context.Context, c secretsBothClients, name string) error {
		got, err := c.CredentialList(ctx, &xkmssdk.SecretsListRequest{})
		if err != nil {
			return err
		}
		return secretsWant(assert.ObjectsAreEqual([]string{name}, got.Names), got)
	}},
	{"versions", qrdbsdk.PermissionCredentialsListVersions, func(ctx context.Context, c secretsBothClients, name string) error {
		got, err := c.CredentialListVersions(ctx, &xkmssdk.SecretsListVersionsRequest{Name: name})
		if err != nil {
			return err
		}
		current := map[uint64]bool{}
		for _, v := range got.Versions {
			current[v.Version] = v.IsCurrent
		}
		return secretsWant(assert.ObjectsAreEqual(map[uint64]bool{1: false, 2: true}, current), got)
	}},
	{"metadata", qrdbsdk.PermissionCredentialsStore, func(ctx context.Context, c secretsBothClients, name string) error {
		return c.CredentialSetMetadata(ctx, &xkmssdk.SecretsSetMetadataRequest{Name: name, Metadata: map[string]string{"owner": "billing"}})
	}},
	{"describe", qrdbsdk.PermissionCredentialsListVersions, func(ctx context.Context, c secretsBothClients, name string) error {
		got, err := c.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
		if err != nil {
			return err
		}
		return secretsWant(got.Name == name && got.CurrentVersion == 2 && got.DeletedAt == nil && got.Metadata["owner"] == "billing", got)
	}},
	{"set rotation policy", qrdbsdk.PermissionCredentialsRotate, func(ctx context.Context, c secretsBothClients, name string) error {
		return c.CredentialSetRotationPolicy(ctx, &xkmssdk.SecretsSetRotationPolicyRequest{Name: name, Enabled: true, Interval: "720h", RetainVersions: 3})
	}},
	{"rotation policy", qrdbsdk.PermissionCredentialsRotate, func(ctx context.Context, c secretsBothClients, name string) error {
		got, err := c.CredentialRotationPolicy(ctx, name)
		if err != nil {
			return err
		}
		interval, err := time.ParseDuration(got.Interval)
		if err != nil {
			return err
		}
		return secretsWant(got.Enabled && interval == 720*time.Hour && got.RetainVersions == 3 && got.NextRotation != "", got)
	}},
	{"delete", qrdbsdk.PermissionCredentialsDelete, func(ctx context.Context, c secretsBothClients, name string) error {
		return c.CredentialSoftDelete(ctx, &xkmssdk.SecretsSoftDeleteRequest{Name: name})
	}},
	{"undelete", qrdbsdk.PermissionCredentialsDelete, func(ctx context.Context, c secretsBothClients, name string) error {
		return c.CredentialUndelete(ctx, &xkmssdk.SecretsUndeleteRequest{Name: name})
	}},
	{"destroy", qrdbsdk.PermissionCredentialsDelete, func(ctx context.Context, c secretsBothClients, name string) error {
		return c.CredentialDestroyVersions(ctx, &xkmssdk.SecretsDestroyVersionsRequest{Name: name, Versions: []uint64{1}})
	}},
	{"purge", qrdbsdk.PermissionCredentialsDelete, func(ctx context.Context, c secretsBothClients, name string) error {
		return c.CredentialDelete(ctx, name)
	}},
}

// secretsAfter reads the secret back after the verbs that answer nothing.
var secretsAfter = map[string]func(ctx context.Context, c secretsBothClients, name string) error{
	"delete": func(ctx context.Context, c secretsBothClients, name string) error {
		if value, err := c.CredentialRetrieveBuffer(ctx, name); err == nil {
			value.Destroy()
			return errors.New("a deleted secret is still read")
		}
		got, err := c.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
		if err != nil {
			return err
		}
		return secretsWant(got.DeletedAt != nil, got)
	},
	"undelete": func(ctx context.Context, c secretsBothClients, name string) error {
		value, err := c.CredentialRetrieveBuffer(ctx, name)
		return secretIs(value, err, "two")
	},
	"destroy": func(ctx context.Context, c secretsBothClients, name string) error {
		got, err := c.CredentialDescribe(ctx, &xkmssdk.SecretsDescribeRequest{Name: name})
		if err != nil {
			return err
		}
		if err := secretsWant(assert.ObjectsAreEqual([]uint64{1}, got.Destroyed), got); err != nil {
			return err
		}
		value, err := c.CredentialRetrieveBuffer(ctx, name)
		return secretIs(value, err, "two")
	},
	"purge": func(ctx context.Context, c secretsBothClients, name string) error {
		value, err := c.CredentialRetrieveBuffer(ctx, name)
		if err == nil {
			value.Destroy()
			return errors.New("a purged secret is still read")
		}
		var notFound *xkmssdk.SecretsKeyNotFoundError
		if !errors.As(err, &notFound) {
			return fmt.Errorf("get after purge: %w", err)
		}
		return nil
	},
}

// runSecretsVerbs runs the table on one client, a subtest per verb.
func runSecretsVerbs(ctx context.Context, t *testing.T, c secretsBothClients, name string) {
	t.Helper()
	for _, verb := range secretsVerbs {
		t.Run(verb.name, func(t *testing.T) {
			require.NoError(t, verb.call(ctx, c, name))
			if after := secretsAfter[verb.name]; after != nil {
				require.NoError(t, after(ctx, c, name))
			}
		})
	}
}

func TestSecretsOnEveryTransport(t *testing.T) {
	n := startSecretsTransportNode(t)
	createGateTenant(context.Background(), t, n.host.Server, "tenant-a", true)
	u := n.user(t, "tenant-a", "app-a", secretsPermissions...)
	for _, protocol := range secretsTransports {
		t.Run(string(protocol), func(t *testing.T) {
			c, ctx := n.as(t, protocol, u)
			runSecretsVerbs(ctx, t, c, "db-password-"+string(protocol))
		})
	}
}

func TestSecretsOnEveryTransport_TenantsApart(t *testing.T) {
	n := startSecretsTransportNode(t)
	createGateTenant(context.Background(), t, n.host.Server, "tenant-a", true)
	createGateTenant(context.Background(), t, n.host.Server, "tenant-b", true)
	a := n.user(t, "tenant-a", "app-a", secretsPermissions...)
	b := n.user(t, "tenant-b", "app-b", secretsPermissions...)
	for _, protocol := range secretsTransports {
		t.Run(string(protocol), func(t *testing.T) {
			ca, ctxA := n.as(t, protocol, a)
			cb, ctxB := n.as(t, protocol, b)
			name := "shared-name-" + string(protocol)
			require.NoError(t, ca.CredentialStore(ctxA, name, []byte("of-a")))

			_, err := cb.CredentialRetrieveBuffer(ctxB, name)
			var notFound *xkmssdk.SecretsKeyNotFoundError
			require.ErrorAs(t, err, &notFound, "tenant-b does not see tenant-a's secret")
			names, err := cb.CredentialList(ctxB, &xkmssdk.SecretsListRequest{})
			require.NoError(t, err)
			assert.NotContains(t, names.Names, name)

			require.NoError(t, cb.CredentialStore(ctxB, name, []byte("of-b")))
			require.NoError(t, cb.CredentialDelete(ctxB, name))
			value, err := ca.CredentialRetrieveBuffer(ctxA, name)
			require.NoError(t, secretIs(value, err, "of-a"), "tenant-b's put and purge do not touch tenant-a's secret")
		})
	}
}

// secretsDenied reports whether err is protocol's refusal of a caller without
// the permission: go-qrdb's typed error in process, and the transport's own
// status in a *RequestError over the network.
func secretsDenied(protocol xkmssdk.Protocol, err error) bool {
	want, dialled := map[xkmssdk.Protocol]int{
		xkmssdk.ProtocolREST: http.StatusForbidden,
		xkmssdk.ProtocolGRPC: int(codes.PermissionDenied),
		xkmssdk.ProtocolUnix: int(codes.PermissionDenied),
		xkmssdk.ProtocolMCP:  -32003,
	}[protocol]
	if !dialled {
		return errors.Is(err, xkmssdk.ErrSecretsAuthorizationDenied)
	}
	// The MCP client wraps the tool's error in one of its own.
	for err != nil {
		var request *qrdbtransport.RequestError
		if !errors.As(err, &request) {
			return false
		}
		if request.StatusCode == want {
			return true
		}
		err = request.Err
	}
	return false
}

// TestSecretsOnEveryTransport_RefusedWithoutThePermission gives a caller one
// permission at a time: every verb that needs another one is refused, and
// none that needs this one.
func TestSecretsOnEveryTransport_RefusedWithoutThePermission(t *testing.T) {
	n := startSecretsTransportNode(t)
	createGateTenant(context.Background(), t, n.host.Server, "tenant-a", true)
	callers := make([]*secretsUser, len(secretsPermissions))
	for i, held := range secretsPermissions {
		callers[i] = n.user(t, "tenant-a", fmt.Sprintf("holder-%d", i), held)
	}
	for _, protocol := range secretsTransports {
		t.Run(string(protocol), func(t *testing.T) {
			for i, held := range secretsPermissions {
				c, ctx := n.as(t, protocol, callers[i])
				for _, verb := range secretsVerbs {
					// The secret need not exist: the permission is checked
					// before the store is read.
					err := verb.call(ctx, c, "nobody-stored-this-"+string(protocol))
					assert.Equal(t, verb.permission != held, secretsDenied(protocol, err), "%s with only %s: %v", verb.name, held, err)
				}
			}
		})
	}
}

func TestSecretsOnEveryTransport_DestroyedVersionStaysGone(t *testing.T) {
	n := startSecretsTransportNode(t)
	createGateTenant(context.Background(), t, n.host.Server, "tenant-a", true)
	u := n.user(t, "tenant-a", "app-a", secretsPermissions...)
	for _, protocol := range secretsTransports {
		t.Run(string(protocol), func(t *testing.T) {
			c, ctx := n.as(t, protocol, u)
			name := "destroyed-" + string(protocol)
			require.NoError(t, c.CredentialStore(ctx, name, []byte("one")))
			_, err := c.CredentialRotate(ctx, &xkmssdk.SecretsRotateRequest{Name: name, NewValue: []byte("two"), GracePeriodSeconds: 3600})
			require.NoError(t, err)
			require.NoError(t, c.CredentialDestroyVersions(ctx, &xkmssdk.SecretsDestroyVersionsRequest{Name: name, Versions: []uint64{1}}))

			gone := func(when string) {
				_, err := c.CredentialRetrieveVersionBuffer(ctx, &xkmssdk.SecretsRetrieveVersionRequest{Name: name, Version: 1})
				if protocol == secretsInProcess {
					require.ErrorIs(t, err, xkmssdk.ErrSecretsVersionDestroyed, when)
					return
				}
				// Over the network the sentinel arrives as text in the
				// answer for a version that cannot be read.
				var notFound *xkmssdk.SecretsKeyNotFoundError
				require.ErrorAs(t, err, &notFound, when)
				require.ErrorContains(t, err, xkmssdk.ErrSecretsVersionDestroyed.Error(), when)
			}
			gone("after destroy")
			require.NoError(t, c.CredentialSoftDelete(ctx, &xkmssdk.SecretsSoftDeleteRequest{Name: name}))
			require.NoError(t, c.CredentialUndelete(ctx, &xkmssdk.SecretsUndeleteRequest{Name: name}))
			gone("after delete and undelete")
			got, err := c.CredentialRotate(ctx, &xkmssdk.SecretsRotateRequest{Name: name, NewValue: []byte("three")})
			require.NoError(t, err)
			assert.Equal(t, uint64(3), got.NewVersion, "the destroyed number is not used again")
			gone("after a new version")
		})
	}
}

// bearerProxy serves protocol's listener over TLS and adds token to every
// request. go-qrdb's REST and MCP clients cannot carry a token, and this is
// how the test asks what the listeners answer to one.
func (n *secretsTransportNode) bearerProxy(t *testing.T, protocol xkmssdk.Protocol, token string) (address string, clientTLS *tls.Config) {
	t.Helper()
	upstream := &http.Transport{TLSClientConfig: n.trust()}
	t.Cleanup(upstream.CloseIdleConnections)
	target := &url.URL{Scheme: "https", Host: n.address(protocol)}
	srv := httptest.NewUnstartedServer(&httputil.ReverseProxy{
		Transport: upstream,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Header.Set("Authorization", "Bearer "+token)
		},
	})
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv.Listener.Addr().String(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
}

// TestSecretsOnEveryTransport_SessionToken runs the table for a caller whose
// only credential is a session token. OpenSecrets presents it over gRPC and
// Unix. Over REST and MCP it refuses the token, and the table runs against
// the listener through bearerProxy.
func TestSecretsOnEveryTransport_SessionToken(t *testing.T) {
	n := startSecretsTransportNode(t)
	createGateTenant(context.Background(), t, n.host.Server, "tenant-a", true)
	u := n.user(t, "tenant-a", "app-a", secretsPermissions...)
	token := mintTestSessionJWTForTenant(t, u.name, u.tenant)
	for _, protocol := range []xkmssdk.Protocol{
		xkmssdk.ProtocolREST, xkmssdk.ProtocolGRPC, xkmssdk.ProtocolUnix, xkmssdk.ProtocolMCP,
	} {
		t.Run(string(protocol), func(t *testing.T) {
			cfg := xkmssdk.BackendConfig{TLSConfig: n.trust(), JWTToken: token}
			if protocol == xkmssdk.ProtocolREST || protocol == xkmssdk.ProtocolMCP {
				_, err := xkmssdk.OpenSecrets(secretsDeadline(t, 30*time.Second), &xkmssdk.BackendConfig{
					Protocol: protocol, Address: n.address(protocol), TLSConfig: n.trust(), JWTToken: token,
				})
				require.ErrorIs(t, err, xkmssdk.ErrNotSupported, "go-qrdb's client has no place for the token")
				address, clientTLS := n.bearerProxy(t, protocol, token)
				cfg = xkmssdk.BackendConfig{Address: address, TLSConfig: clientTLS}
			}
			c := n.open(t, protocol, cfg)
			runSecretsVerbs(secretsDeadline(t, 2*time.Minute), t, c, "token-"+string(protocol))
		})
	}
}
