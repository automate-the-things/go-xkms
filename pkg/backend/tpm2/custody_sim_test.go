// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build tpm_simulator

package tpm2

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyCustodyReadsTheECDHObject: the custody of a TPM-generated ECDH key
// is read from the object DeriveKeyECDH loads; on the simulator the sealed
// key is reported as held in software, and a deleted key has no custody.
func TestKeyCustodyReadsTheECDHObject(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()

	attrs := &types.KeyAttributes{
		CN:            "custody-ecdh",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := backend.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	got, err := backend.KeyCustody(ctx, attrs)
	if err != nil {
		t.Fatalf("KeyCustody: %v", err)
	}
	if got != softwareReport(types.KeyNonExportable) {
		t.Fatalf("KeyCustody = %v, want %v", got, softwareReport(types.KeyNonExportable))
	}

	if err := backend.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	if got, err := backend.KeyCustody(ctx, attrs); err == nil {
		t.Fatalf("KeyCustody after DeleteKey = %v, want an error", got)
	}
}

// TestKeyCustodyRefusesAttributesDeleteKeyWouldUnseal: an EC key resolves by
// its name with KeyAlgorithm unset, but DeleteKey would then unseal it and
// fail before deleting its blobs, so custody is refused for those
// attributes and the key stays destroyable by the ones that name it (#3216).
func TestKeyCustodyRefusesAttributesDeleteKeyWouldUnseal(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()

	attrs := &types.KeyAttributes{
		CN:            "custody-unset-algorithm",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := backend.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	unset := *attrs
	unset.KeyAlgorithm = x509.UnknownPublicKeyAlgorithm
	got, err := backend.KeyCustody(ctx, &unset)
	if !errors.Is(err, errCustodyKeyAlgorithm) {
		t.Fatalf("KeyCustody with no key algorithm = %v, %v; want errCustodyKeyAlgorithm", got, err)
	}
	if got != (types.KeyCustodyReport{}) {
		t.Fatalf("KeyCustody with no key algorithm = %v, want %v", got, types.KeyCustodyReport{})
	}
	if got, err := backend.KeyCustody(ctx, attrs); err != nil || got != softwareReport(types.KeyNonExportable) {
		t.Fatalf("KeyCustody = %v, %v; want %v", got, err, softwareReport(types.KeyNonExportable))
	}
	if err := backend.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
}

// TestKeyCustodyScopeCloseFailureGivesNoReport: a report is never returned
// beside an error, also when the key was judged and only its scope fails to
// close.
func TestKeyCustodyScopeCloseFailureGivesNoReport(t *testing.T) {
	backend := simSigningBackend(t)
	attrs := &types.KeyAttributes{
		CN:            "custody-scope-close",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := backend.GenerateKey(context.Background(), attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	scope := func(release func() error) *keyScope {
		return &keyScope{tpm: backend.tpm, keys: backend.keyBackend, parent: backend.srkAttrs, release: release}
	}
	got, _, err := scopeCustody(scope(func() error { return errScopeCause }), attrs)
	if !errors.Is(err, errScopeCause) {
		t.Fatalf("scopeCustody = %v, %v; want errScopeCause", got, err)
	}
	if got != (types.KeyCustodyReport{}) {
		t.Fatalf("scopeCustody with a failed close = %v, want no report", got)
	}

	// The same key in a scope that closes is reported.
	if got, _, err := scopeCustody(scope(nil), attrs); err != nil || got != unlocatedReport(types.KeyNonExportable) {
		t.Fatalf("scopeCustody = %v, %v; want %v", got, err, unlocatedReport(types.KeyNonExportable))
	}
}

// TestKeyCustodyFollowsTheLoadingTPM: a backend over a reused simulator TPM
// (NewBackendWithTPM, no backend Config) judges custody from the TPM that
// loads the key, so a simulator-backed key is not hardware (#3131). The
// backend did not open that TPM, so it does not say where it is.
func TestKeyCustodyFollowsTheLoadingTPM(t *testing.T) {
	outer := simSigningBackend(t)
	ctx := context.Background()

	reused, err := NewBackendWithTPM(&ExternalTPMConfig{TPM: outer.tpm, KeyBackend: outer.keyBackend})
	if err != nil {
		t.Fatalf("NewBackendWithTPM: %v", err)
	}
	if reused.config != nil {
		t.Fatalf("NewBackendWithTPM config = %v, want nil", reused.config)
	}

	attrs := &types.KeyAttributes{
		CN:            "custody-reused-sim",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := reused.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	got, err := reused.KeyCustody(ctx, attrs)
	if err != nil {
		t.Fatalf("KeyCustody: %v", err)
	}
	if got != unlocatedReport(types.KeyNonExportable) {
		t.Fatalf("KeyCustody = %v, want %v", got, unlocatedReport(types.KeyNonExportable))
	}
}

// TestKeyCustodyLocalityOfInjectedTransport: a TPM over a transport its
// caller supplied states a Config that names the simulator, but the transport
// can lead anywhere. A key on it is reported at an unknown place, when the
// backend was handed that TPM and when a tenant scope runs on it, for a key
// loaded from its blobs and for one at a persistent handle.
func TestKeyCustodyLocalityOfInjectedTransport(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()

	simTPM, ok := backend.tpm.(*pkgtpm2.TPM2)
	if !ok {
		t.Fatalf("backend TPM is %T, want *pkgtpm2.TPM2", backend.tpm)
	}
	cfg := *simTPM.Config()
	module, err := pkgtpm2.NewTPM2(&pkgtpm2.Params{
		Backend:   backend.keyBackend,
		Config:    &cfg,
		Logger:    slog.Default(),
		Transport: simTPM.Transport(),
	})
	injected, ok := module.(*pkgtpm2.TPM2)
	if !ok || injected == nil {
		t.Fatalf("NewTPM2 over the simulator transport = %T, %v", module, err)
	}
	handed, err := NewBackendWithTPM(&ExternalTPMConfig{TPM: injected, KeyBackend: backend.keyBackend})
	if err != nil {
		t.Fatalf("NewBackendWithTPM: %v", err)
	}

	blobs := &types.KeyAttributes{
		CN:            "custody-injected-transport",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	persistent := persistentKeyAttrs("custody-injected-persistent", tpm2.TPMHandle(0x81000118))
	for _, attrs := range []*types.KeyAttributes{blobs, persistent} {
		if _, err := backend.GenerateKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateKey %s: %v", attrs.CN, err)
		}
		want := softwareReport(types.KeyNonExportable)
		if got, err := backend.KeyCustody(ctx, attrs); err != nil || got != want {
			t.Fatalf("KeyCustody of %s on the TPM the backend opened = %v, %v; want %v", attrs.CN, got, err, want)
		}
		want = unlocatedReport(types.KeyNonExportable)
		if got, err := handed.KeyCustody(ctx, attrs); err != nil || got != want {
			t.Fatalf("KeyCustody of %s on a TPM handed in = %v, %v; want %v", attrs.CN, got, err, want)
		}
	}

	backend.SetScopeProvider(&scopeTPMProvider{tpm: injected, keys: backend.keyBackend, parent: backend.srkAttrs})
	t.Cleanup(func() { backend.SetScopeProvider(nil) })
	tenant := *blobs
	tenant.TenantID = "tenant-injected"
	want := unlocatedReport(types.KeyNonExportable)
	if got, err := backend.KeyCustody(ctx, &tenant); err != nil || got != want {
		t.Fatalf("KeyCustody in the tenant scope = %v, %v; want %v", got, err, want)
	}
}

// TestKeyCustodyLocalityOfTheOpenTransport: the Config of the TPM the
// backend opened is the caller's to change, and the TPM answers over the
// transport it has until an open succeeds. The locality stays that of the
// open transport while the Config names another endpoint, after an open that
// fails on it, and after one that succeeds.
func TestKeyCustodyLocalityOfTheOpenTransport(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	attrs := &types.KeyAttributes{
		CN:            "custody-open-transport",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := backend.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	check := func(when string) {
		t.Helper()
		want := softwareReport(types.KeyNonExportable)
		if got, err := backend.KeyCustody(ctx, attrs); err != nil || got != want {
			t.Fatalf("KeyCustody %s = %v, %v; want %v", when, got, err, want)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	nobody := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	check("on the simulator")
	backend.tpm.Config().CommandAddress = nobody
	check("with a TCP address configured and not opened")
	if err := backend.tpm.Open(); err == nil {
		t.Fatal("Open on an address nobody listens on succeeded")
	}
	check("after an open that failed")
	backend.tpm.Config().CommandAddress = ""
	if err := backend.tpm.Open(); err != nil {
		t.Fatalf("Open on the simulator: %v", err)
	}
	check("after an open that succeeded")
}

// TestKeyCustodyRefusesAClosedTenantTPM: a tenant scope's TPM runs over a
// transport its caller supplied. Once that TPM is closed its scope reports no
// custody, though the transport it was given still answers.
func TestKeyCustodyRefusesAClosedTenantTPM(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	simTPM, ok := backend.tpm.(*pkgtpm2.TPM2)
	if !ok {
		t.Fatalf("backend TPM is %T, want *pkgtpm2.TPM2", backend.tpm)
	}
	cfg := *simTPM.Config()
	module, err := pkgtpm2.NewTPM2(&pkgtpm2.Params{
		Backend:   backend.keyBackend,
		Config:    &cfg,
		Logger:    slog.Default(),
		Transport: simTPM.Transport(),
	})
	tenantTPM, ok := module.(*pkgtpm2.TPM2)
	if !ok || tenantTPM == nil {
		t.Fatalf("NewTPM2 over the simulator transport = %T, %v", module, err)
	}
	attrs := &types.KeyAttributes{
		CN:            "custody-closed-tenant",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := backend.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	backend.SetScopeProvider(&scopeTPMProvider{tpm: tenantTPM, keys: backend.keyBackend, parent: backend.srkAttrs})
	t.Cleanup(func() { backend.SetScopeProvider(nil) })
	tenant := *attrs
	tenant.TenantID = "tenant-closed"
	want := unlocatedReport(types.KeyNonExportable)
	if got, err := backend.KeyCustody(ctx, &tenant); err != nil || got != want {
		t.Fatalf("KeyCustody in the open tenant scope = %v, %v; want %v", got, err, want)
	}

	if err := tenantTPM.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	got, err := backend.KeyCustody(ctx, &tenant)
	// The load of the key reports its cause as text.
	if err == nil || !strings.Contains(err.Error(), pkgtpm2.ErrTransportNotInitialized.Error()) || got != (types.KeyCustodyReport{}) {
		t.Fatalf("KeyCustody in the closed tenant scope = %v, %v; want ErrTransportNotInitialized", got, err)
	}
	// The transport the tenant's TPM was given is the backend's and open.
	backend.SetScopeProvider(nil)
	if got, err := backend.KeyCustody(ctx, attrs); err != nil || got != softwareReport(types.KeyNonExportable) {
		t.Fatalf("KeyCustody on the backend's TPM = %v, %v; want %v", got, err, softwareReport(types.KeyNonExportable))
	}
}

// TestKeyCustodyKindOfTheOpenTransport: a key on the open simulator is
// reported in software after the Config stopped naming a simulator, as no
// open followed the change.
func TestKeyCustodyKindOfTheOpenTransport(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()
	attrs := &types.KeyAttributes{
		CN:            "custody-open-kind",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	persistent := persistentKeyAttrs("custody-open-kind-persistent", tpm2.TPMHandle(0x81000119))
	for _, attrs := range []*types.KeyAttributes{attrs, persistent} {
		if _, err := backend.GenerateKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateKey %s: %v", attrs.CN, err)
		}
	}
	cfg := backend.tpm.Config()
	cfg.UseSimulator = false
	cfg.CommandAddress = ""
	t.Cleanup(func() { cfg.UseSimulator = true })
	want := softwareReport(types.KeyNonExportable)
	for _, attrs := range []*types.KeyAttributes{attrs, persistent} {
		if got, err := backend.KeyCustody(ctx, attrs); err != nil || got != want {
			t.Fatalf("KeyCustody of %s = %v, %v; want %v", attrs.CN, got, err, want)
		}
	}
}

// fakeTCPTPM listens as a TCP TPM does, answers every command with an error
// and returns its address and the codes of the commands it got.
func fakeTCPTPM(t *testing.T) (string, func() []tpm2.TPMCC) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var codes []tpm2.TPMCC
	serve := func(c net.Conn) {
		defer func() { _ = c.Close() }()
		for {
			// TPM_SEND_COMMAND (4), locality (1) and length (4).
			var head [9]byte
			if _, err := io.ReadFull(c, head[:]); err != nil {
				return
			}
			cmd := make([]byte, binary.BigEndian.Uint32(head[5:]))
			if _, err := io.ReadFull(c, cmd); err != nil || len(cmd) < 10 {
				return
			}
			mu.Lock()
			codes = append(codes, tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])))
			mu.Unlock()
			// Length, a header that carries TPM_RC_FAILURE, and the end.
			rsp := []byte{0, 0, 0, 10, 0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1, 0, 0, 0, 0}
			if _, err := c.Write(rsp); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().String(), func() []tpm2.TPMCC {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(codes)
	}
}

// afterReadTPM is a TPM that calls read once, when it has read an object.
type afterReadTPM struct {
	*pkgtpm2.TPM2
	read func()
	once sync.Once
}

func (a *afterReadTPM) ReadHandle(h tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, error) {
	name, pub, err := a.TPM2.ReadHandle(h)
	a.once.Do(a.read)
	return name, pub, err
}

// waitForLock returns once a goroutine in the function named by frame waits
// for the write lock of a RWMutex, or done is closed.
func waitForLock(frame string, done <-chan struct{}) {
	stacks := make([]byte, 1<<22)
	for {
		select {
		case <-done:
			return
		default:
		}
		for _, g := range bytes.Split(stacks[:runtime.Stack(stacks, true)], []byte("\n\n")) {
			state, _, _ := bytes.Cut(g, []byte("\n"))
			if bytes.Contains(state, []byte("[sync.RWMutex.Lock")) && bytes.Contains(g, []byte(frame)) {
				return
			}
		}
		runtime.Gosched()
	}
}

// TestKeyCustodyHoldsTheTransport: an open or a close of the TPM that comes
// once the key is loaded waits for the query. The report is that of the TPM
// the key was loaded on, and the loaded object is not flushed from the TPM
// that comes after it.
func TestKeyCustodyHoldsTheTransport(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frame  string
		change func(*pkgtpm2.TPM2) error
	}{
		{"open", "(*TPM2).installTransport", (*pkgtpm2.TPM2).Open},
		{"close", "(*TPM2).closeInner", (*pkgtpm2.TPM2).Close},
	} {
		for _, attrs := range []*types.KeyAttributes{
			{
				CN:            "custody-held",
				KeyAlgorithm:  x509.ECDSA,
				KeyType:       types.KeyTypeEncryption,
				StoreType:     types.StoreTPM2,
				ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
			},
			persistentKeyAttrs("custody-held-persistent", tpm2.TPMHandle(0x8100011a)),
		} {
			t.Run(tc.name+", "+attrs.CN, func(t *testing.T) {
				backend := simSigningBackend(t)
				ctx := context.Background()
				simTPM, ok := backend.tpm.(*pkgtpm2.TPM2)
				if !ok {
					t.Fatalf("backend TPM is %T, want *pkgtpm2.TPM2", backend.tpm)
				}
				if _, err := backend.GenerateKey(ctx, attrs); err != nil {
					t.Fatalf("GenerateKey: %v", err)
				}
				addr, commands := fakeTCPTPM(t)
				changed := make(chan struct{})
				backend.tpm = &afterReadTPM{TPM2: simTPM, read: func() {
					cfg := simTPM.Config()
					cfg.CommandAddress, cfg.PlatformAddress = addr, addr
					go func() {
						defer close(changed)
						// The other TPM answers nothing but errors, so
						// what the open makes of it does not matter.
						_ = tc.change(simTPM)
					}()
					waitForLock(tc.frame, changed)
				}}

				got, err := backend.KeyCustody(ctx, attrs)
				<-changed
				if want := softwareReport(types.KeyNonExportable); err != nil || got != want {
					t.Errorf("KeyCustody = %v, %v; want %v", got, err, want)
				}
				if slices.Contains(commands(), tpm2.TPMCCFlushContext) {
					t.Error("an object of the replaced TPM was flushed from the one that replaced it")
				}
			})
		}
	}
}

// scopeTPMProvider is a ScopeProvider whose every scope is on tpm, with the
// backend's key store and storage parent.
type scopeTPMProvider struct {
	ScopeProvider
	tpm    *pkgtpm2.TPM2
	keys   store.KeyBackend
	parent *types.KeyAttributes
}

func (p *scopeTPMProvider) ScopeTPM(_ context.Context, tenant string) (*tpmpolicy.ScopeTPM, error) {
	return &tpmpolicy.ScopeTPM{Scope: tenant, TPM: p.tpm, Keys: p.keys, Parent: p.parent}, nil
}

// TestKeyCustodyFollowsTheTenantScopeTPM: custody is judged from the TPM of
// the tenant scope that loads the key, not from the backend's own TPM. The
// backend runs on the simulator; the tenant scope's TPM reaches the same
// simulator over a caller-supplied transport with a device Config, as a
// tenant vTPM does, and has no known provenance, so custody is refused for
// the tenant scope where the backend's own TPM would answer software
// (#3216).
func TestKeyCustodyFollowsTheTenantScopeTPM(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()

	simTPM, ok := backend.tpm.(*pkgtpm2.TPM2)
	if !ok {
		t.Fatalf("backend TPM is %T, want *pkgtpm2.TPM2", backend.tpm)
	}
	cfg := *simTPM.Config()
	cfg.UseSimulator = false
	cfg.Device = "/dev/tpmrm0"
	tenantModule, err := pkgtpm2.NewTPM2(&pkgtpm2.Params{
		Backend:   backend.keyBackend,
		Config:    &cfg,
		Logger:    slog.Default(),
		Transport: simTPM.Transport(),
	})
	tenantTPM, ok := tenantModule.(*pkgtpm2.TPM2)
	if !ok || tenantTPM == nil {
		t.Fatalf("NewTPM2 over the simulator transport = %T, %v", tenantModule, err)
	}

	attrs := &types.KeyAttributes{
		CN:            "custody-tenant-scope",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeEncryption,
		StoreType:     types.StoreTPM2,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := backend.GenerateKey(ctx, attrs); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if got, err := backend.KeyCustody(ctx, attrs); err != nil || got != softwareReport(types.KeyNonExportable) {
		t.Fatalf("KeyCustody on the backend's TPM = %v, %v; want %v", got, err, softwareReport(types.KeyNonExportable))
	}

	backend.SetScopeProvider(&scopeTPMProvider{tpm: tenantTPM, keys: backend.keyBackend, parent: backend.srkAttrs})
	t.Cleanup(func() { backend.SetScopeProvider(nil) })
	tenant := *attrs
	tenant.TenantID = "tenant-custody"
	got, err := backend.KeyCustody(ctx, &tenant)
	if !errors.Is(err, errCustodyProvenance) {
		t.Fatalf("KeyCustody in the tenant scope = %v, %v; want errCustodyProvenance", got, err)
	}
	if got != (types.KeyCustodyReport{}) {
		t.Fatalf("KeyCustody in the tenant scope = %v, want %v", got, types.KeyCustodyReport{})
	}

	// The same tenant scope on the backend's simulator TPM answers software.
	backend.SetScopeProvider(&scopeTPMProvider{tpm: simTPM, keys: backend.keyBackend, parent: backend.srkAttrs})
	if got, err := backend.KeyCustody(ctx, &tenant); err != nil || got != softwareReport(types.KeyNonExportable) {
		t.Fatalf("KeyCustody in a simulator tenant scope = %v, %v; want %v", got, err, softwareReport(types.KeyNonExportable))
	}
}
