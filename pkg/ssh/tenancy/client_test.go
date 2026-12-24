// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package tenancy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	pkgauthorized "github.com/jeremyhahn/go-xkms/pkg/ssh/authorized"
	sshbackend "github.com/jeremyhahn/go-xkms/pkg/ssh/backend"
	pkgkeys "github.com/jeremyhahn/go-xkms/pkg/ssh/keys"
	pkgknownhosts "github.com/jeremyhahn/go-xkms/pkg/ssh/known_hosts"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

const (
	tenantA = "tenant-a"
	tenantB = "tenant-b"
)

var (
	// Each identity is a bound account (Subject = UserSubject(UserID)):
	// User-scope ownership is decided on the bound account. aliceB is the
	// same account number in another tenant, so equal subjects in two
	// tenants stay covered.
	aliceA   = boundAccount(tenantA, 7, "alice")
	bobA     = boundAccount(tenantA, 8, "bob")
	adminB   = boundAccount(tenantB, 9, "b-admin")
	aliceB   = boundAccount(tenantB, 7, "alice")
	platform = boundAccount(qrdbsdk.SystemTenantID, 1, "root")
)

func as(id *auth.Identity) context.Context {
	return auth.WithIdentity(context.Background(), id)
}

// grants is a PermissionChecker holding ssh:service for the listed
// "<tenant>/<subject>" principals and nothing else.
type grants map[string]bool

// errNotGranted is grants' refusal.
var errNotGranted = errors.New("tenancy test: permission not granted")

// AuthorizeCaller implements PermissionChecker.
func (g grants) AuthorizeCaller(ctx context.Context, resource, action string) error {
	id := auth.GetIdentity(ctx)
	if id != nil && resource+":"+action == "ssh:service" && g[id.TenantID+"/"+id.Subject] {
		return nil
	}
	return errNotGranted
}

// TestPermissionService_IsTheXKMSOwnedWholePermission pins ssh:service as a
// whole permission this package declares: go-qrdb's registry has no such
// name, so xkms owns it and pkg/auth declares no ssh resource for it.
func TestPermissionService_IsTheXKMSOwnedWholePermission(t *testing.T) {
	assert.Equal(t, qrdbsdk.Permission("ssh:service"), PermissionService)
	for _, p := range []qrdbsdk.Permission{qrdbsdk.PermissionSSHRead, qrdbsdk.PermissionSSHWrite, qrdbsdk.PermissionSSHDelete} {
		assert.NotEqual(t, p, PermissionService, "ssh:service must not shadow a go-qrdb permission")
	}
}

// serviceGrants holds ssh:service for alice of tenant A and tenant B's admin.
var serviceGrants = grants{tenantA + "/7": true, tenantB + "/9": true}

// boundAccount returns an identity bound to account userID in tenantID.
func boundAccount(tenantID string, userID uint64, username string) *auth.Identity {
	id := &auth.Identity{TenantID: tenantID}
	id.BindUser(userID, username)
	return id
}

// newTestClient returns the tenancy client over an empty in-memory datastore
// and, when withBackend is set, a software crypto backend named "software".
func newTestClient(t *testing.T, withBackend bool) (sdkssh.Client, types.KeyProvider) {
	t.Helper()
	opts := Options{DAOs: testutil.NewMemoryDAOFactory(), Permissions: serviceGrants}
	var kp types.KeyProvider
	var err error
	if withBackend {
		kp, err = software.NewBackend(&software.Config{KeyStorage: storage.New()})
		require.NoError(t, err)
		opts.Resolver = sshbackend.ResolverFunc(func(_ context.Context, id string) (types.KeyProvider, error) {
			if id != "software" {
				return nil, &sshbackend.BackendNotFoundError{BackendID: id}
			}
			return kp, nil
		})
	}
	client, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	return client, kp
}

func publicLine(t *testing.T) (string, gossh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := gossh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey()))), signer.PublicKey()
}

func generate(t *testing.T, c sdkssh.Client, id *auth.Identity, scope, owner, name string) *sdkssh.Key {
	t.Helper()
	key, err := c.Keys().Generate(as(id), sdkssh.GenerateRequest{Scope: scope, Owner: owner, Name: name, Algorithm: "ed25519"})
	require.NoError(t, err)
	return key
}

// requireRefusedAsMissing proves err is an *OwnerBindingError whose rendered
// text is exactly miss's.
func requireRefusedAsMissing(t *testing.T, err, miss error) {
	t.Helper()
	require.Error(t, miss, "control: the genuine miss must fail")
	require.Error(t, err)
	var refusal *OwnerBindingError
	require.True(t, errors.As(err, &refusal), "expected *OwnerBindingError, got %T", err)
	assert.Equal(t, miss.Error(), err.Error(), "the refusal must render as the genuine miss")
}

func TestNew_RequiresDAOs(t *testing.T) {
	_, err := New(Options{})
	var nilErr *NilInputError
	require.True(t, errors.As(err, &nilErr))
	assert.Equal(t, "DAOs", nilErr.Field)
	assert.Equal(t, "ssh/tenancy: nil input: DAOs", err.Error())
}

func TestClose_Idempotent(t *testing.T) {
	c, err := New(Options{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	require.NoError(t, c.Close())
	require.NoError(t, c.Close())
}

// TestKeys_OwnerBinding walks every key operation across the owner matrix.
func TestKeys_OwnerBinding(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)
	generate(t, c, adminB, "tenant", tenantB, "b-key")
	generate(t, c, bobA, "user", "8", "bob-key")
	generate(t, c, aliceB, "user", "7", "alice-b-key")
	generate(t, c, adminB, "service", "b-admin", "svc-key")

	refs := map[string]sdkssh.GetKeyRequest{
		"tenant": {Scope: "tenant", Owner: tenantB, Name: "b-key"},
		"user":   {Scope: "user", Owner: "8", Name: "bob-key"},
	}
	for name, ref := range refs {
		t.Run(name, func(t *testing.T) {
			ctx := as(aliceA)
			_, err := c.Keys().Get(ctx, ref)
			_, miss := empty.Keys().Get(ctx, ref)
			requireRefusedAsMissing(t, err, miss)

			_, err = c.Keys().ExportPublic(ctx, sdkssh.ExportRequest(ref))
			_, miss = empty.Keys().ExportPublic(ctx, sdkssh.ExportRequest(ref))
			requireRefusedAsMissing(t, err, miss)

			_, err = c.Keys().Signer(ctx, ref)
			_, miss = empty.Keys().Signer(ctx, ref)
			requireRefusedAsMissing(t, err, miss)

			err = c.Keys().Delete(ctx, sdkssh.DeleteKeyRequest(ref))
			miss = empty.Keys().Delete(ctx, sdkssh.DeleteKeyRequest(ref))
			requireRefusedAsMissing(t, err, miss)

			_, err = c.Keys().Generate(ctx, sdkssh.GenerateRequest{Scope: ref.Scope, Owner: ref.Owner, Name: "planted", Algorithm: "ed25519"})
			var notFound *pkgkeys.KeyNotFoundError
			require.True(t, errors.As(err, &notFound), "a refused generate is the key's not-found, got %v", err)

			_, err = c.Keys().Import(ctx, sdkssh.ImportRequest{Scope: ref.Scope, Owner: ref.Owner, Name: "planted", PEM: []byte("unused")}, nil)
			require.True(t, errors.As(err, &notFound), "a refused import is the key's not-found, got %v", err)
		})
	}

	// The alice of tenant B shares the attacker's subject, so user/alice is
	// alice's own address -- but in her own tenant's partition, where
	// alice-b-key is genuinely absent, and a key she creates there under the
	// same name is hers, not a replacement of tenant B's.
	t.Run("same subject other tenant", func(t *testing.T) {
		ref := sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "alice-b-key"}
		_, err := c.Keys().Get(as(aliceA), ref)
		_, miss := empty.Keys().Get(as(aliceA), ref)
		require.Error(t, err)
		assert.Equal(t, miss.Error(), err.Error())
		_, err = c.Keys().Signer(as(aliceA), ref)
		require.Error(t, err)

		mine := generate(t, c, aliceA, "user", "7", "alice-b-key")
		theirs, err := c.Keys().Get(as(aliceB), ref)
		require.NoError(t, err)
		assert.NotEqual(t, theirs.Fingerprint, mine.Fingerprint, "tenant B's key was replaced")
		require.NoError(t, c.Keys().Delete(as(aliceA), sdkssh.DeleteKeyRequest(ref)))
	})

	// Nothing was deleted or planted.
	for id, owner := range map[*auth.Identity][2]string{adminB: {"tenant", tenantB}, bobA: {"user", "8"}, aliceB: {"user", "7"}} {
		keys, err := c.Keys().List(as(id), sdkssh.ListKeysRequest{Scope: owner[0], Owner: owner[1]})
		require.NoError(t, err)
		require.Len(t, keys, 1, "%s's keys changed", id.Subject)
	}
}

// TestKeys_OmittedUserOwnerIsCaller pins rulings 937/938 on the server path
// (#2284): a user-scope request that names no owner addresses the
// authenticated caller's own keys and pins, before authorization and storage
// access, so a client that sends no --key-owner still reaches its own signer.
func TestKeys_OmittedUserOwnerIsCaller(t *testing.T) {
	c, _ := newTestClient(t, false)
	generate(t, c, bobA, "user", "8", "bob-key")

	created := generate(t, c, aliceA, "user", "7", "laptop")

	own := sdkssh.GetKeyRequest{Scope: "user", Owner: "", Name: "laptop"}
	got, err := c.Keys().Get(as(aliceA), own)
	require.NoError(t, err)
	assert.Equal(t, created.Fingerprint, got.Fingerprint)
	signer, err := c.Keys().Signer(as(aliceA), own)
	require.NoError(t, err)
	require.NotNil(t, signer)
	_, err = c.Keys().ExportPublic(as(aliceA), sdkssh.ExportRequest(own))
	require.NoError(t, err)

	// The omitted owner is the caller, never another user of the tenant.
	_, err = c.Keys().Signer(as(aliceA), sdkssh.GetKeyRequest{Scope: "user", Name: "bob-key"})
	require.Error(t, err, "alice reached bob's key through an omitted owner")

	// A caller with no identity gets no owner filled in.
	_, err = c.Keys().Signer(context.Background(), own)
	require.Error(t, err)

	// Known-host pins are written under an explicit owner (an ownerless
	// Add is refused: TestAdd_OmittedOwnerRefused) and listed under it.
	line, _ := publicLine(t)
	require.NoError(t, c.KnownHosts().Add(as(aliceA), sdkssh.AddKnownHostRequest{Scope: "user", Owner: "7", Host: "h.example.com", PublicKey: line}))
	pins, err := c.KnownHosts().List(as(aliceA), sdkssh.ListKnownHostsRequest{Scope: "user", Owner: "7"})
	require.NoError(t, err)
	require.Len(t, pins, 1)
	assert.Equal(t, "7", pins[0].Owner)

	// Mutations other than create still need an explicit owner (Codex
	// round 3 on #2360): an omitted owner is refused as before.
	require.Error(t, c.Keys().Delete(as(aliceA), sdkssh.DeleteKeyRequest(own)))
	_, err = c.Keys().Get(as(aliceA), sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "laptop"})
	require.NoError(t, err, "a delete with an omitted owner left the caller's key")
}

// TestKeys_OmittedUserOwnerEverySurface runs each surface of #2284 with an omitted user-scope owner.
func TestKeys_OmittedUserOwnerEverySurface(t *testing.T) {
	c, _ := newTestClient(t, false)
	created := generate(t, c, aliceA, "user", "7", "laptop")
	generate(t, c, bobA, "user", "8", "laptop")
	own := sdkssh.GetKeyRequest{Scope: "user", Name: "laptop"}
	h1, h2 := newHandshakeServer(t), newHandshakeServer(t)
	pinHost(t, c, aliceA, "user", "7", h1.hostLine)
	pinHost(t, c, bobA, "user", "8", h2.hostLine)

	t.Run("key read", func(t *testing.T) {
		got, err := c.Keys().Get(as(aliceA), own)
		require.NoError(t, err)
		assert.Equal(t, created.Fingerprint, got.Fingerprint)
	})
	t.Run("export", func(t *testing.T) {
		got, err := c.Keys().ExportPublic(as(aliceA), sdkssh.ExportRequest(own))
		require.NoError(t, err)
		want, err := c.Keys().ExportPublic(as(aliceA), sdkssh.ExportRequest{Scope: "user", Owner: "7", Name: "laptop"})
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})
	t.Run("signing", func(t *testing.T) {
		got, err := c.Keys().Signer(as(aliceA), own)
		require.NoError(t, err)
		want, err := c.Keys().Signer(as(aliceA), sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "laptop"})
		require.NoError(t, err)
		assert.Equal(t, want.PublicKey().Marshal(), got.PublicKey().Marshal())
	})
	t.Run("known-host check", func(t *testing.T) {
		line, pub := publicLine(t)
		require.NoError(t, c.KnownHosts().Add(as(aliceA), sdkssh.AddKnownHostRequest{Scope: "user", Owner: "7", Host: "kh.example.com", PublicKey: line}))
		require.NoError(t, c.KnownHosts().Verify(as(aliceA), "user", "", "kh.example.com", pub))
		require.Error(t, c.KnownHosts().Verify(as(bobA), "user", "", "kh.example.com", pub), "bob's check read alice's pin")
	})
	t.Run("session host-key pin", func(t *testing.T) {
		req := sdkssh.SessionDialRequest{KeyScope: "user", KeyName: "laptop", HostKeyScope: "user",
			Host: "127.0.0.1", Port: h1.port, User: "u", TimeoutSeconds: 5}
		session, err := c.Session().Dial(as(aliceA), req)
		require.NoError(t, err, "the caller's H1 pin admits the handshake")
		require.NoError(t, session.Close())
		req.Port = h2.port
		session, err = c.Session().Dial(as(aliceA), req)
		requireHostKeyRefused(t, session, err)
	})
	t.Run("console host-key pin", func(t *testing.T) {
		req := sdkssh.ConsoleConnectRequest{KeyScope: "user", KeyName: "laptop", Host: "127.0.0.1", Port: h1.port, User: "u"}
		console, err := c.Console(as(aliceA), req, sdkssh.ConsoleConfig{})
		require.NoError(t, err, "the caller's H1 pin admits the handshake")
		require.NoError(t, console.Close())
		req.Port = h2.port
		console, err = c.Console(as(aliceA), req, sdkssh.ConsoleConfig{})
		requireHostKeyRefused(t, console, err)
	})
	t.Run("authorized-key verification", func(t *testing.T) {
		line, pub := publicLine(t)
		require.NoError(t, c.AuthorizedKeys().Add(as(aliceA), sdkssh.AddAuthorizedKeyRequest{Scope: "user", Owner: "7", Name: "ak", Line: line}))
		_, err := c.AuthorizedKeys().Verify(as(aliceA), "user", "", pub)
		require.NoError(t, err)
		_, err = c.AuthorizedKeys().Verify(as(bobA), "user", "", pub)
		require.Error(t, err, "bob's verification read alice's authorized key")
	})
	t.Run("authorized-key lookup by name refused", func(t *testing.T) {
		line, _ := publicLine(t)
		require.NoError(t, c.AuthorizedKeys().Add(as(aliceA), sdkssh.AddAuthorizedKeyRequest{Scope: "user", Owner: "7", Name: "by-name", Line: line}))
		_, err := c.AuthorizedKeys().Get(as(aliceA), "user", "", "by-name")
		require.Error(t, err)
	})
	t.Run("isolation", func(t *testing.T) {
		got, err := c.Keys().Get(as(bobA), own)
		require.NoError(t, err)
		assert.NotEqual(t, created.Fingerprint, got.Fingerprint, "bob's omitted owner reached alice's key")
	})
}

// TestKeys_OmittedUserOwnerRefusesRemovals: the caller default covers lookup
// and signing only. Deleting a key, removing a host-key pin and removing an
// authorized-key entry with an omitted user-scope owner are refused and
// leave the record in place.
func TestKeys_OmittedUserOwnerRefusesRemovals(t *testing.T) {
	c, _ := newTestClient(t, false)
	generate(t, c, aliceA, "user", "7", "laptop")
	line, pub := publicLine(t)
	require.NoError(t, c.KnownHosts().Add(as(aliceA), sdkssh.AddKnownHostRequest{Scope: "user", Owner: "7", Host: "h.example.com", PublicKey: line}))
	require.NoError(t, c.AuthorizedKeys().Add(as(aliceA), sdkssh.AddAuthorizedKeyRequest{Scope: "user", Owner: "7", Name: "entry", Line: line}))

	require.Error(t, c.Keys().Delete(as(aliceA), sdkssh.DeleteKeyRequest{Scope: "user", Name: "laptop"}))
	require.Error(t, c.KnownHosts().Remove(as(aliceA), sdkssh.RemoveKnownHostRequest{Scope: "user", Host: "h.example.com"}))
	require.Error(t, c.AuthorizedKeys().Remove(as(aliceA), "user", "", "entry"))

	_, err := c.Keys().Get(as(aliceA), sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "laptop"})
	require.NoError(t, err, "key survived")
	require.NoError(t, c.KnownHosts().Verify(as(aliceA), "user", "7", "h.example.com", pub), "pin survived")
	_, err = c.AuthorizedKeys().Get(as(aliceA), "user", "7", "entry")
	require.NoError(t, err, "authorized entry survived")
}

// An omitted owner never reaches a key write (Codex round 4 on #2360): an
// ownerless Generate or Import for an existing name is refused and the
// stored key keeps its fingerprint. The caller default covers lookups and
// signing only.
func TestKeys_OmittedUserOwnerRefusesWrites(t *testing.T) {
	c, _ := newTestClient(t, false)
	original := generate(t, c, aliceA, "user", "7", "laptop")

	_, err := c.Keys().Generate(as(aliceA), sdkssh.GenerateRequest{Scope: "user", Name: "laptop", Algorithm: "ed25519"})
	require.Error(t, err, "an ownerless Generate was accepted")

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := gossh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	_, err = c.Keys().Import(as(aliceA), sdkssh.ImportRequest{Scope: "user", Name: "laptop", PEM: pem.EncodeToMemory(block)}, nil)
	require.Error(t, err, "an ownerless Import was accepted")

	got, err := c.Keys().Get(as(aliceA), sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "laptop"})
	require.NoError(t, err)
	assert.Equal(t, original.Fingerprint, got.Fingerprint, "the stored key was replaced")
}

// TestSession_OmittedKeyOwnerIsCaller dials with no key owner and no
// host-key owner: the binding resolves both to the caller, so the dial
// gets past the owner binding and fails only on the unreachable target.
// Known-host Verify and Callback resolve an omitted owner the same way.
func TestSession_OmittedKeyOwnerIsCaller(t *testing.T) {
	c, _ := newTestClient(t, false)
	generate(t, c, bobA, "user", "8", "bob-key")
	generate(t, c, adminB, "tenant", tenantB, "b-key")
	h1, h2 := newHandshakeServer(t), newHandshakeServer(t)
	// 127.0.0.1 is pinned to H1 for the caller and to H2 for another
	// owner of the same scope, so the handshake passes only when the
	// dial reads the caller's own pins.
	pinHost(t, c, bobA, "user", "8", h1.hostLine)
	pinHost(t, c, aliceA, "user", "7", h2.hostLine)
	pinHost(t, c, adminB, "user", "9", h1.hostLine)
	pinHost(t, c, aliceB, "user", "7", h2.hostLine)

	cases := map[string]struct {
		id  *auth.Identity
		req sdkssh.SessionDialRequest
	}{
		"omitted key owner": {bobA, sdkssh.SessionDialRequest{KeyScope: "user", KeyName: "bob-key"}},
		"omitted key and host-key owner": {bobA, sdkssh.SessionDialRequest{KeyScope: "user", KeyName: "bob-key",
			HostKeyScope: "user"}},
		"explicit key owner, omitted host-key owner": {bobA, sdkssh.SessionDialRequest{KeyScope: "user", KeyOwner: "8",
			KeyName: "bob-key"}},
		// A tenant key owner names the tenant, not a user, so the caller's
		// user pins are named explicitly: an omitted host-key owner would
		// reuse the key owner, as SessionDialRequest documents.
		"user host keys under a tenant key": {adminB, sdkssh.SessionDialRequest{KeyScope: "tenant", KeyOwner: tenantB,
			KeyName: "b-key", HostKeyScope: "user", HostKeyOwner: "9"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.req.Host, tc.req.User, tc.req.TimeoutSeconds = "127.0.0.1", "u", 5

			accept := tc.req
			accept.Port = h1.port
			session, err := c.Session().Dial(as(tc.id), accept)
			require.NoError(t, err, "the caller's H1 pin admits the handshake")
			require.NoError(t, session.Close())

			reject := tc.req
			reject.Port = h2.port
			session, err = c.Session().Dial(as(tc.id), reject)
			requireHostKeyRefused(t, session, err)
		})
	}

	line, pub := publicLine(t)
	require.NoError(t, c.KnownHosts().Add(as(aliceA), sdkssh.AddKnownHostRequest{Scope: "user", Owner: "7", Host: "h.example.com", PublicKey: line}))
	require.NoError(t, c.KnownHosts().Verify(as(aliceA), "user", "", "h.example.com", pub))
	require.NoError(t, c.KnownHosts().Callback(as(aliceA), "user", "")("h.example.com:22", &net.TCPAddr{}, pub))
}

// handshakeServer is an in-process SSH server on 127.0.0.1 with one host
// key; it accepts any client key and every session channel request.
type handshakeServer struct {
	port     int
	hostLine string
}

func newHandshakeServer(t *testing.T) handshakeServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := gossh.NewSignerFromKey(priv)
	require.NoError(t, err)
	cfg := &gossh.ServerConfig{
		// Approved algorithms only, so the handshake also completes when the
		// tests run with GODEBUG=fips140=only.
		Config: gossh.Config{
			KeyExchanges: []string{"ecdh-sha2-nistp256"},
			Ciphers:      []string{"aes128-ctr"},
			MACs:         []string{"hmac-sha2-256-etm@openssh.com"},
		},
		PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveHandshake(conn, cfg)
		}
	}()
	return handshakeServer{
		port:     ln.Addr().(*net.TCPAddr).Port,
		hostLine: strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey()))),
	}
}

func serveHandshake(conn net.Conn, cfg *gossh.ServerConfig) {
	defer func() { _ = conn.Close() }()
	sc, chans, reqs, err := gossh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	go gossh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(gossh.UnknownChannelType, "session only")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range chReqs {
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			}
			_ = ch.Close()
		}()
	}
}

func pinHost(t *testing.T, c sdkssh.Client, id *auth.Identity, scope, owner, line string) {
	t.Helper()
	require.NoError(t, c.KnownHosts().Add(as(id), sdkssh.AddKnownHostRequest{Scope: scope, Owner: owner,
		Host: "127.0.0.1", PublicKey: line}))
}

// requireHostKeyRefused asserts a dial failed host-key verification: the
// target's key is pinned only under another owner.
func requireHostKeyRefused(t *testing.T, session interface{ Close() error }, err error) {
	t.Helper()
	if err == nil {
		_ = session.Close()
		t.Fatal("the handshake passed against a key pinned only under another owner")
	}
	var refusal *OwnerBindingError
	require.False(t, errors.As(err, &refusal), "an omitted owner was refused: %v", err)
	var mismatch *pkgknownhosts.MismatchError
	var notFound *pkgknownhosts.NotFoundError
	require.True(t, errors.As(err, &mismatch) || errors.As(err, &notFound),
		"want a host-key mismatch or unknown host, got %v", err)
}

// TestConsole_OmittedKeyOwnerIsCaller covers the tenancy (embedded) console:
// with no key owner it keeps the console's authentication key and host-key
// pins under the caller. `xkey ssh console` against an xkmsd server is
// covered in go-xkey/cmd/xkey/cmd/ssh_console_server_test.go.
func TestConsole_OmittedKeyOwnerIsCaller(t *testing.T) {
	c, _ := newTestClient(t, false)
	generate(t, c, aliceA, "user", "7", "laptop")
	generate(t, c, bobA, "user", "8", "bob-key")
	h1, h2 := newHandshakeServer(t), newHandshakeServer(t)
	pinHost(t, c, bobA, "user", "8", h1.hostLine)
	pinHost(t, c, aliceA, "user", "7", h2.hostLine)
	cfg := sdkssh.ConsoleConfig{}

	for name, owner := range map[string]string{"omitted key owner": "", "explicit key owner": "8"} {
		t.Run(name, func(t *testing.T) {
			req := sdkssh.ConsoleConnectRequest{KeyScope: "user", KeyOwner: owner, KeyName: "bob-key",
				Host: "127.0.0.1", Port: h1.port, User: "u"}
			console, err := c.Console(as(bobA), req, cfg)
			require.NoError(t, err, "the caller's H1 pin admits the handshake")
			require.NoError(t, console.Close())

			req.Port = h2.port
			console, err = c.Console(as(bobA), req, cfg)
			requireHostKeyRefused(t, console, err)
		})
	}

	_, err := c.Console(as(aliceA), sdkssh.ConsoleConnectRequest{KeyScope: "user", KeyName: "bob-key",
		Host: "127.0.0.1", Port: h1.port, User: "u"}, cfg)
	var notFound *pkgkeys.KeyNotFoundError
	require.True(t, errors.As(err, &notFound), "alice reached bob's key through an omitted owner: %v", err)
}

// TestKeys_ServiceScope proves a service-scoped key is reachable only with
// the explicit ssh:service permission, only in the caller's own tenant, and
// not at all when no permission checker is wired.
func TestKeys_ServiceScope(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)
	theirs := generate(t, c, adminB, "service", "ci", "deploy")
	ref := sdkssh.GetKeyRequest{Scope: "service", Owner: "ci", Name: "deploy"}

	// Without ssh:service, bob is refused as if the key were missing, and
	// cannot plant one.
	_, err := c.Keys().Generate(as(bobA), sdkssh.GenerateRequest{Scope: "service", Owner: "ci", Name: "deploy", Algorithm: "ed25519"})
	var refusal *OwnerBindingError
	require.ErrorAs(t, err, &refusal)
	var serviceErr *scope.ServiceScopeError
	require.ErrorAs(t, refusal.Cause, &serviceErr, "the cause names the missing permission")

	// Alice holds ssh:service in tenant A: she creates and reads tenant A's
	// service keys for any workload...
	mine := generate(t, c, aliceA, "service", "ci", "deploy")
	got, err := c.Keys().Get(as(aliceA), ref)
	require.NoError(t, err)
	assert.Equal(t, mine.Fingerprint, got.Fingerprint)
	assert.NotEqual(t, theirs.Fingerprint, mine.Fingerprint, "tenant B's service key must be unreachable from tenant A")

	// ...and bob, in the same tenant, still reaches none of them.
	_, err = c.Keys().Get(as(bobA), ref)
	_, miss := empty.Keys().Get(as(bobA), ref)
	requireRefusedAsMissing(t, err, miss)
	listed, err := c.Keys().List(as(bobA), sdkssh.ListKeysRequest{})
	require.NoError(t, err)
	assert.Empty(t, listed, "bob's listing must omit service keys")
	listed, err = c.Keys().List(as(aliceA), sdkssh.ListKeysRequest{Scope: "service"})
	require.NoError(t, err)
	require.Len(t, listed, 1)

	// Tenant B's key is untouched.
	got, err = c.Keys().Get(as(adminB), ref)
	require.NoError(t, err)
	assert.Equal(t, theirs.Fingerprint, got.Fingerprint)

	// With no permission checker the scope is closed, even to alice.
	closed, err := New(Options{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closed.Close()) })
	_, err = closed.Keys().Generate(as(aliceA), sdkssh.GenerateRequest{Scope: "service", Owner: "ci", Name: "deploy", Algorithm: "ed25519"})
	require.ErrorAs(t, err, &refusal)
}

// TestKeys_PlatformCannotReachPersonalKeys proves a user's personal keys stay
// private from a system-tenant caller, which owns only its own.
func TestKeys_PlatformCannotReachPersonalKeys(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)
	generate(t, c, bobA, "user", "8", "bob-key")
	ref := sdkssh.GetKeyRequest{Scope: "user", Owner: "8", Name: "bob-key"}

	_, err := c.Keys().Get(as(platform), ref)
	_, miss := empty.Keys().Get(as(platform), ref)
	requireRefusedAsMissing(t, err, miss)
	var refusal *OwnerBindingError
	require.ErrorAs(t, err, &refusal)
	var crossUser *scope.CrossUserError
	require.ErrorAs(t, refusal.Cause, &crossUser)

	err = c.Keys().Delete(as(platform), sdkssh.DeleteKeyRequest(ref))
	require.Error(t, err)
	_, err = c.Keys().Get(as(bobA), ref)
	require.NoError(t, err, "bob's key must survive the platform's refused delete")

	// The platform's own personal keys are its own.
	generate(t, c, platform, "user", "1", "root-key")
	_, err = c.Keys().Get(as(platform), sdkssh.GetKeyRequest{Scope: "user", Owner: "1", Name: "root-key"})
	require.NoError(t, err)
}

// TestKeys_Owners is the positive control.
func TestKeys_Owners(t *testing.T) {
	c, _ := newTestClient(t, false)
	generate(t, c, aliceA, "tenant", tenantA, "a-key")
	generate(t, c, aliceA, "user", "7", "alice-key")
	generate(t, c, aliceA, "service", "alice", "alice-svc")
	generate(t, c, aliceB, "user", "7", "alice-b-key")

	// Alice sees exactly her three; the alice of tenant B exactly hers.
	keys, err := c.Keys().List(as(aliceA), sdkssh.ListKeysRequest{})
	require.NoError(t, err)
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		names = append(names, k.Name)
	}
	assert.ElementsMatch(t, []string{"a-key", "alice-key", "alice-svc"}, names)

	keys, err = c.Keys().List(as(aliceB), sdkssh.ListKeysRequest{Scope: "user", Owner: "7"})
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "alice-b-key", keys[0].Name)

	signer, err := c.Keys().Signer(as(aliceA), sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "alice-key"})
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, []byte("payload"))
	require.NoError(t, err)
	_, err = c.Keys().ExportPublic(as(aliceA), sdkssh.ExportRequest{Scope: "user", Owner: "7", Name: "alice-key"})
	require.NoError(t, err)
	require.NoError(t, c.Keys().Delete(as(aliceA), sdkssh.DeleteKeyRequest{Scope: "user", Owner: "7", Name: "alice-key"}))

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := gossh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	imported, err := c.Keys().Import(as(aliceA), sdkssh.ImportRequest{Scope: "user", Owner: "7", Name: "imported", PEM: pem.EncodeToMemory(block)}, nil)
	require.NoError(t, err)
	assert.Equal(t, "imported", imported.Name)
}

// TestPlatform_ConfinedToSystemTenant proves a system-tenant caller is served
// from the platform partition and reaches no other tenant's keys: it can
// neither read, list nor write a tenant's shared keys.
func TestPlatform_ConfinedToSystemTenant(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)
	generate(t, c, platform, "tenant", qrdbsdk.SystemTenantID, "sys-key")
	generate(t, c, adminB, "tenant", tenantB, "b-key")
	keys, err := c.Keys().List(as(platform), sdkssh.ListKeysRequest{})
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "sys-key", keys[0].Name)

	ref := sdkssh.GetKeyRequest{Scope: "tenant", Owner: tenantB, Name: "b-key"}
	_, err = c.Keys().Get(as(platform), ref)
	_, miss := empty.Keys().Get(as(platform), ref)
	requireRefusedAsMissing(t, err, miss)
	var refusal *OwnerBindingError
	require.ErrorAs(t, err, &refusal)
	var crossTenant *scope.CrossTenantError
	require.ErrorAs(t, refusal.Cause, &crossTenant)

	keys, err = c.Keys().List(as(platform), sdkssh.ListKeysRequest{Scope: "tenant", Owner: tenantB})
	require.NoError(t, err)
	assert.Empty(t, keys)

	_, err = c.Keys().Generate(as(platform), sdkssh.GenerateRequest{Scope: "tenant", Owner: tenantB, Name: "planted", Algorithm: "ed25519"})
	require.ErrorAs(t, err, &refusal)
	_, err = c.Keys().Get(as(adminB), sdkssh.GetKeyRequest{Scope: "tenant", Owner: tenantB, Name: "planted"})
	require.Error(t, err, "the refused write must not land in tenant B")
}

// TestNoIdentity_Refused proves a request carrying no identity reaches
// nothing: every address is refused as missing and a listing is empty.
func TestNoIdentity_Refused(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)
	generate(t, c, platform, "tenant", qrdbsdk.SystemTenantID, "sys-key")
	generate(t, c, aliceA, "tenant", tenantA, "a-key")

	for _, ref := range []sdkssh.GetKeyRequest{
		{Scope: "tenant", Owner: qrdbsdk.SystemTenantID, Name: "sys-key"},
		{Scope: "tenant", Owner: tenantA, Name: "a-key"},
	} {
		_, err := c.Keys().Get(context.Background(), ref)
		_, miss := empty.Keys().Get(context.Background(), ref)
		requireRefusedAsMissing(t, err, miss)
		var refusal *OwnerBindingError
		require.ErrorAs(t, err, &refusal)
		var unauthenticated *scope.UnauthenticatedError
		require.ErrorAs(t, refusal.Cause, &unauthenticated)
	}

	keys, err := c.Keys().List(context.Background(), sdkssh.ListKeysRequest{})
	require.NoError(t, err)
	assert.Empty(t, keys)
	_, err = c.Keys().Generate(context.Background(), sdkssh.GenerateRequest{Scope: "tenant", Owner: qrdbsdk.SystemTenantID, Name: "k", Algorithm: "ed25519"})
	var refusal *OwnerBindingError
	require.ErrorAs(t, err, &refusal)
}

// TestPlatform_InvalidTenantOwner proves an owner no tenant can have is
// answered as missing and never written.
func TestPlatform_InvalidTenantOwner(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)

	ref := sdkssh.GetKeyRequest{Scope: "tenant", Owner: "bad:tenant", Name: "k"}
	_, err := c.Keys().Get(as(platform), ref)
	_, miss := empty.Keys().Get(as(aliceA), ref)
	requireRefusedAsMissing(t, err, miss)

	_, err = c.Keys().Generate(as(platform), sdkssh.GenerateRequest{Scope: "tenant", Owner: "bad:tenant", Name: "k", Algorithm: "ed25519"})
	var refusal *OwnerBindingError
	require.True(t, errors.As(err, &refusal))

	keys, err := c.Keys().List(as(platform), sdkssh.ListKeysRequest{Scope: "tenant", Owner: "bad:tenant"})
	require.NoError(t, err)
	assert.Empty(t, keys)
}

// TestInvalidScope proves an unknown scope is the SDK's own bad-request
// answer for every caller and every operation family.
func TestInvalidScope(t *testing.T) {
	c, _ := newTestClient(t, false)
	var scopeErr *sdkssh.InvalidScopeError
	_, err := c.Keys().Get(as(aliceA), sdkssh.GetKeyRequest{Scope: "galaxy", Owner: tenantA, Name: "k"})
	require.True(t, errors.As(err, &scopeErr))
	_, err = c.Keys().Generate(as(aliceA), sdkssh.GenerateRequest{Scope: "galaxy", Owner: tenantA, Name: "k", Algorithm: "ed25519"})
	require.True(t, errors.As(err, &scopeErr))
	_, err = c.Keys().List(as(aliceA), sdkssh.ListKeysRequest{Scope: "galaxy"})
	require.True(t, errors.As(err, &scopeErr))
	_, err = c.KnownHosts().List(as(platform), sdkssh.ListKnownHostsRequest{Scope: "galaxy"})
	require.True(t, errors.As(err, &scopeErr))
	_, err = c.AuthorizedKeys().List(as(platform), sdkssh.ListAuthorizedKeysRequest{Scope: "galaxy"})
	require.True(t, errors.As(err, &scopeErr))

	cb := c.KnownHosts().Callback(as(aliceA), "galaxy", tenantA)
	_, pub := publicLine(t)
	require.True(t, errors.As(cb("h.example.com", &net.TCPAddr{}, pub), &scopeErr))
}

// TestCallerTenantInvariant proves a tenant-scoped identity whose tenant
// cannot root a partition is an internal failure, never a success.
func TestCallerTenantInvariant(t *testing.T) {
	c, _ := newTestClient(t, false)
	broken := &auth.Identity{Subject: "eve", TenantID: "a/b"}
	_, err := c.Keys().Generate(as(broken), sdkssh.GenerateRequest{Scope: "tenant", Owner: "a/b", Name: "k", Algorithm: "ed25519"})
	var tenantErr *CallerTenantError
	require.True(t, errors.As(err, &tenantErr))
	assert.Equal(t, "a/b", tenantErr.TenantID)
	assert.Contains(t, err.Error(), "ssh/tenancy: caller tenant a/b")
	require.NotNil(t, errors.Unwrap(err))

	_, err = c.Keys().List(as(broken), sdkssh.ListKeysRequest{})
	require.True(t, errors.As(err, &tenantErr))
}

// TestKnownHosts_OwnerBinding covers every pin operation.
func TestKnownHosts_OwnerBinding(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)
	line, pub := publicLine(t)
	require.NoError(t, c.KnownHosts().Add(as(adminB), sdkssh.AddKnownHostRequest{Scope: "tenant", Owner: tenantB, Host: "b.example.com", PublicKey: line}))

	ctx := as(aliceA)
	rm := sdkssh.RemoveKnownHostRequest{Scope: "tenant", Owner: tenantB, Host: "b.example.com"}
	requireRefusedAsMissing(t, c.KnownHosts().Remove(ctx, rm), empty.KnownHosts().Remove(ctx, rm))
	requireRefusedAsMissing(t,
		c.KnownHosts().Verify(ctx, "tenant", tenantB, "b.example.com", pub),
		empty.KnownHosts().Verify(ctx, "tenant", tenantB, "b.example.com", pub))

	cb := c.KnownHosts().Callback(ctx, "tenant", tenantB)
	missCb := empty.KnownHosts().Callback(ctx, "tenant", tenantB)
	requireRefusedAsMissing(t, cb("b.example.com:22", &net.TCPAddr{}, pub), missCb("b.example.com:22", &net.TCPAddr{}, pub))

	err := c.KnownHosts().Add(ctx, sdkssh.AddKnownHostRequest{Scope: "tenant", Owner: tenantB, Host: "planted.example.com", PublicKey: line})
	var notFound *pkgknownhosts.NotFoundError
	require.True(t, errors.As(err, &notFound), "a refused add is the pin's not-found, got %v", err)

	pins, err := c.KnownHosts().List(ctx, sdkssh.ListKnownHostsRequest{})
	require.NoError(t, err)
	assert.Empty(t, pins)
	pins, err = c.KnownHosts().List(as(adminB), sdkssh.ListKnownHostsRequest{})
	require.NoError(t, err)
	require.Len(t, pins, 1, "tenant B's pins changed")

	// The owner verifies, and its callback admits the pinned key.
	require.NoError(t, c.KnownHosts().Verify(as(adminB), "tenant", tenantB, "b.example.com", pub))
	require.NoError(t, c.KnownHosts().Callback(as(adminB), "tenant", tenantB)("b.example.com:22", &net.TCPAddr{}, pub))
	require.NoError(t, c.KnownHosts().Remove(as(adminB), rm))
}

// TestAuthorizedKeys_OwnerBinding covers every authorized_keys operation.
func TestAuthorizedKeys_OwnerBinding(t *testing.T) {
	c, _ := newTestClient(t, false)
	empty, _ := newTestClient(t, false)
	line, pub := publicLine(t)
	require.NoError(t, c.AuthorizedKeys().Add(as(bobA), sdkssh.AddAuthorizedKeyRequest{Scope: "user", Owner: "8", Name: "bob-entry", Line: line}))

	ctx := as(aliceA)
	_, err := c.AuthorizedKeys().Get(ctx, "user", "8", "bob-entry")
	_, miss := empty.AuthorizedKeys().Get(ctx, "user", "8", "bob-entry")
	requireRefusedAsMissing(t, err, miss)
	_, err = c.AuthorizedKeys().Verify(ctx, "user", "8", pub)
	_, miss = empty.AuthorizedKeys().Verify(ctx, "user", "8", pub)
	requireRefusedAsMissing(t, err, miss)
	requireRefusedAsMissing(t,
		c.AuthorizedKeys().Remove(ctx, "user", "8", "bob-entry"),
		empty.AuthorizedKeys().Remove(ctx, "user", "8", "bob-entry"))

	err = c.AuthorizedKeys().Add(ctx, sdkssh.AddAuthorizedKeyRequest{Scope: "user", Owner: "8", Name: "planted", Line: line})
	var notFound *pkgauthorized.NotFoundError
	require.True(t, errors.As(err, &notFound), "a refused add is the entry's not-found, got %v", err)

	entries, err := c.AuthorizedKeys().List(ctx, sdkssh.ListAuthorizedKeysRequest{Scope: "user", Owner: "8"})
	require.NoError(t, err)
	assert.Empty(t, entries)
	entries, err = c.AuthorizedKeys().List(as(bobA), sdkssh.ListAuthorizedKeysRequest{})
	require.NoError(t, err)
	require.Len(t, entries, 1, "bob's entries changed")

	// Emit addresses no asset and answers every caller.
	out, err := c.AuthorizedKeys().Emit(ctx, sdkssh.EmitRequest{PublicKey: line, Comment: "c"})
	require.NoError(t, err)
	assert.Contains(t, out, "c")
	_, err = c.AuthorizedKeys().Emit(ctx, sdkssh.EmitRequest{PublicKey: "not a key"})
	require.Error(t, err)

	// The owner reaches its entry.
	_, err = c.AuthorizedKeys().Get(as(bobA), "user", "8", "bob-entry")
	require.NoError(t, err)
	_, err = c.AuthorizedKeys().Verify(as(bobA), "user", "8", pub)
	require.NoError(t, err)
	require.NoError(t, c.AuthorizedKeys().Remove(as(bobA), "user", "8", "bob-entry"))
}

// TestSession_Refusals proves a session never authenticates with a foreign
// key or verifies against foreign pins. Every refusal is decided before any
// network dial.
func TestSession_Refusals(t *testing.T) {
	c, _ := newTestClient(t, false)
	generate(t, c, bobA, "user", "8", "bob-key")
	generate(t, c, adminB, "tenant", tenantB, "b-key")

	cases := map[string]struct {
		id  *auth.Identity
		req sdkssh.SessionDialRequest
	}{
		"foreign key": {aliceA, sdkssh.SessionDialRequest{KeyScope: "user", KeyOwner: "8", KeyName: "bob-key", Host: "h.example.com", User: "u"}},
		"foreign pins": {bobA, sdkssh.SessionDialRequest{KeyScope: "user", KeyOwner: "8", KeyName: "bob-key",
			HostKeyScope: "tenant", HostKeyOwner: tenantB, Host: "h.example.com", User: "u"}},
		"platform across partitions": {platform, sdkssh.SessionDialRequest{KeyScope: "tenant", KeyOwner: tenantB, KeyName: "b-key",
			HostKeyScope: "user", HostKeyOwner: "1", Host: "h.example.com", User: "u"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.Session().Dial(as(tc.id), tc.req)
			var refusal *OwnerBindingError
			require.True(t, errors.As(err, &refusal), "expected a refusal, got %v", err)
			var notFound *pkgkeys.KeyNotFoundError
			assert.True(t, errors.As(err, &notFound))
		})
	}

	var scopeErr *sdkssh.InvalidScopeError
	_, err := c.Session().Dial(as(aliceA), sdkssh.SessionDialRequest{KeyScope: "galaxy"})
	require.True(t, errors.As(err, &scopeErr))
	_, err = c.Session().Dial(as(bobA), sdkssh.SessionDialRequest{KeyScope: "user", KeyOwner: "8", HostKeyScope: "galaxy"})
	require.True(t, errors.As(err, &scopeErr))
}

// TestConsole_Refusals proves a console never opens with a foreign key.
func TestConsole_Refusals(t *testing.T) {
	c, _ := newTestClient(t, false)
	generate(t, c, bobA, "user", "8", "bob-key")

	_, err := c.Console(as(aliceA), sdkssh.ConsoleConnectRequest{KeyScope: "user", KeyOwner: "8", KeyName: "bob-key", Host: "h.example.com", User: "u"}, sdkssh.ConsoleConfig{})
	var refusal *OwnerBindingError
	require.True(t, errors.As(err, &refusal), "expected a refusal, got %v", err)
	assert.Equal(t, "console", refusal.Op)
	assert.Equal(t, tenantA, refusal.CallerTenantID)
	assert.Equal(t, "7", refusal.CallerSubject)

	var scopeErr *sdkssh.InvalidScopeError
	_, err = c.Console(as(aliceA), sdkssh.ConsoleConnectRequest{KeyScope: "galaxy"}, sdkssh.ConsoleConfig{})
	require.True(t, errors.As(err, &scopeErr))
}

// TestBackendKeys_NamespacedPerTenant proves two tenants whose SSH keys
// share an address -- the same subject, scope and name -- get distinct
// backend keys, each signing with its own material.
func TestBackendKeys_NamespacedPerTenant(t *testing.T) {
	c, kp := newTestClient(t, true)
	req := sdkssh.GenerateRequest{Scope: "user", Owner: "7", Name: "hw", Algorithm: "ecdsa-p256", Backend: "software"}
	keyA, err := c.Keys().Generate(as(aliceA), req)
	require.NoError(t, err)
	keyB, err := c.Keys().Generate(as(aliceB), req)
	require.NoError(t, err)
	assert.NotEqual(t, keyA.Fingerprint, keyB.Fingerprint, "each tenant must mint its own backend key")
	assert.Equal(t, keyA.BackendKeyID, keyB.BackendKeyID, "the addresses collide; only the tenant namespace separates them")

	for id, key := range map[*auth.Identity]*sdkssh.Key{aliceA: keyA, aliceB: keyB} {
		signer, err := c.Keys().Signer(as(id), sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "hw"})
		require.NoError(t, err)
		sig, err := signer.Sign(rand.Reader, []byte("payload"))
		require.NoError(t, err)
		pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(key.PublicKey))
		require.NoError(t, err)
		require.NoError(t, pub.Verify([]byte("payload"), sig), "%s signed with another tenant's key", id.TenantID)
	}

	all, err := kp.ListKeys(context.Background())
	require.NoError(t, err)
	tenants := map[string]bool{}
	for _, attrs := range all {
		tenants[attrs.TenantID] = true
	}
	assert.True(t, tenants[tenantA] && tenants[tenantB], "backend keys must carry their tenant, got %v", tenants)

	// A platform backend key carries no tenant.
	_, err = c.Keys().Generate(as(platform), sdkssh.GenerateRequest{Scope: "user", Owner: "1", Name: "hw", Algorithm: "ed25519", Backend: "software"})
	require.NoError(t, err)

	// Deleting tenant A's key leaves tenant B's signer working.
	require.NoError(t, c.Keys().Delete(as(aliceA), sdkssh.DeleteKeyRequest{Scope: "user", Owner: "7", Name: "hw"}))
	_, err = c.Keys().Signer(as(aliceB), sdkssh.GetKeyRequest{Scope: "user", Owner: "7", Name: "hw"})
	require.NoError(t, err)
}

// TestBackendKeys_DistinctAddressesDoNotCollide is the end-to-end regression
// for go-xkms#1238: "user/12/3" and "user/1/23" are two distinct SSH key
// addresses (owner="a-b" name="c" vs. owner="a" name="b-c"), and each must
// generate, sign and round-trip through Get as its own key on the real
// software backend -- not silently alias the other's backend CN. Both
// addresses are generated by two platform principals whose subjects are the
// two owners, since scope=user binds every caller -- the platform included --
// to its own subject; both live in the platform partition, which drives both
// addresses through one backend namespace.
func TestBackendKeys_DistinctAddressesDoNotCollide(t *testing.T) {
	c, kp := newTestClient(t, true)
	// Bound accounts 12 and 1: user/12/3 and user/1/23 collide if the
	// address parts are joined without a separator.
	platformAB := boundAccount(qrdbsdk.SystemTenantID, 12, "a-b")
	platformA := boundAccount(qrdbsdk.SystemTenantID, 1, "a")
	ctx := context.Background()

	key1, err := c.Keys().Generate(as(platformAB), sdkssh.GenerateRequest{
		Scope: "user", Owner: "12", Name: "3", Algorithm: "ed25519", Backend: "software",
	})
	require.NoError(t, err)
	key2, err := c.Keys().Generate(as(platformA), sdkssh.GenerateRequest{
		Scope: "user", Owner: "1", Name: "23", Algorithm: "ed25519", Backend: "software",
	})
	require.NoError(t, err)

	require.NotEqual(t, key1.BackendKeyID, key2.BackendKeyID,
		"user/12/3 and user/1/23 must not share a backend key")
	require.NotEqual(t, key1.Fingerprint, key2.Fingerprint)

	all, err := kp.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, all, 2, "each address must own its own backend key")

	// Each address's Signer produces a signature that verifies only under
	// its own address's public key -- proving the two are genuinely
	// distinct keys, not one key answering for both addresses.
	signer1, err := c.Keys().Signer(as(platformAB), sdkssh.GetKeyRequest{Scope: "user", Owner: "12", Name: "3"})
	require.NoError(t, err)
	signer2, err := c.Keys().Signer(as(platformA), sdkssh.GetKeyRequest{Scope: "user", Owner: "1", Name: "23"})
	require.NoError(t, err)

	msg := []byte("go-xkms#1238")
	sig1, err := signer1.Sign(rand.Reader, msg)
	require.NoError(t, err)
	sig2, err := signer2.Sign(rand.Reader, msg)
	require.NoError(t, err)

	pub1, _, _, _, err := gossh.ParseAuthorizedKey([]byte(key1.PublicKey))
	require.NoError(t, err)
	pub2, _, _, _, err := gossh.ParseAuthorizedKey([]byte(key2.PublicKey))
	require.NoError(t, err)

	require.NoError(t, pub1.Verify(msg, sig1))
	require.NoError(t, pub2.Verify(msg, sig2))
	require.Error(t, pub1.Verify(msg, sig2), "user/12/3's key must not accept user/1/23's signature")
	require.Error(t, pub2.Verify(msg, sig1), "user/1/23's key must not accept user/12/3's signature")

	// Get round-trips each address back to its own metadata and public key.
	got1, err := c.Keys().Get(as(platformAB), sdkssh.GetKeyRequest{Scope: "user", Owner: "12", Name: "3"})
	require.NoError(t, err)
	assert.Equal(t, key1.PublicKey, got1.PublicKey)
	assert.Equal(t, key1.BackendKeyID, got1.BackendKeyID)

	got2, err := c.Keys().Get(as(platformA), sdkssh.GetKeyRequest{Scope: "user", Owner: "1", Name: "23"})
	require.NoError(t, err)
	assert.Equal(t, key2.PublicKey, got2.PublicKey)
	assert.Equal(t, key2.BackendKeyID, got2.BackendKeyID)
}

// TestBackendKeys_UnknownBackend proves a tenant partition reports an
// unknown backend as the resolver does.
func TestBackendKeys_UnknownBackend(t *testing.T) {
	c, _ := newTestClient(t, true)
	_, err := c.Keys().Generate(as(aliceA), sdkssh.GenerateRequest{Scope: "user", Owner: "7", Name: "hw", Algorithm: "ed25519", Backend: "nope"})
	var notFound *sshbackend.BackendNotFoundError
	require.True(t, errors.As(err, &notFound), "got %v", err)
}

// TestTenantResolver_NilProvider proves a resolver answering no provider is
// the backend-not-found error, never a nil provider.
func TestTenantResolver_NilProvider(t *testing.T) {
	c := &client{resolver: sshbackend.ResolverFunc(func(context.Context, string) (types.KeyProvider, error) {
		return nil, nil
	})}
	_, err := c.tenantResolver(tenantA).ResolveKeyProvider(context.Background(), "hw")
	var notFound *sshbackend.BackendNotFoundError
	require.True(t, errors.As(err, &notFound))
	assert.Equal(t, "hw", notFound.BackendID)
}

func TestErrors(t *testing.T) {
	miss := &pkgkeys.KeyNotFoundError{ID: "user/bob/k"}
	refusal := &OwnerBindingError{Op: "keys.get", Scope: "user", Owner: "8", Err: miss}
	assert.Equal(t, miss.Error(), refusal.Error())
	assert.Same(t, miss, errors.Unwrap(refusal))

	empty := &EmptyPartitionError{Op: "keys.generate"}
	assert.Equal(t, "ssh/tenancy: the empty partition answered keys.generate: it must hold nothing", empty.Error())

	// A nil genuine miss -- the empty partition answering -- is still a
	// refusal, carrying the invariant failure.
	err := newOwnerBindingError(context.Background(), "keys.generate", "user", "8", nil, nil)
	var partitionErr *EmptyPartitionError
	require.True(t, errors.As(err, &partitionErr))
	var binding *OwnerBindingError
	require.True(t, errors.As(err, &binding))
	assert.Empty(t, binding.CallerTenantID, "a nil identity carries no caller detail")
}
