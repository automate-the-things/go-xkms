//go:build tpm_simulator

package tpm2

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tpmRCOffset is the position of the response code in a TPM response.
const tpmRCOffset = 6

// tpmHandleOffset is the position of the first handle, which follows the
// header of a TPM command or response.
const tpmHandleOffset = 10

// errInjectedCommand answers a command idevidWatchTransport refuses.
var errInjectedCommand = errors.New("injected command failure")

// idevidWatchTransport records, at each TPM2_Sign, the transient objects the
// TPM holds, counts the flushes the TPM refuses, and records at each flush of
// the IDevID primary key whether the operation lock is held. It answers the
// first of those flushes with failFlush, when set, and does not send it. For
// each command code in refuse it answers the command at that position, counted
// from one, with errInjectedCommand.
type idevidWatchTransport struct {
	transport.TPM
	tpm            *TPM2
	failFlush      error
	refuse         map[tpm2.TPMCC]int
	seen           map[tpm2.TPMCC]int
	primary        tpm2.TPMHandle
	loadedAtSign   [][]tpm2.TPMHandle
	lockedAtFlush  []bool
	refusedFlushes int
}

// Send implements transport.TPM.
func (w *idevidWatchTransport) Send(input []byte) ([]byte, error) {
	cc := commandCode(input)
	if at, ok := w.refuse[cc]; ok {
		if w.seen == nil {
			w.seen = make(map[tpm2.TPMCC]int)
		}
		w.seen[cc]++
		if w.seen[cc] == at {
			return nil, errInjectedCommand
		}
	}
	// The first handle of a command, or of a response, follows its header.
	handle := func(message []byte) tpm2.TPMHandle {
		return tpm2.TPMHandle(binary.BigEndian.Uint32(message[tpmHandleOffset : tpmHandleOffset+4]))
	}
	primaryFlush := cc == tpm2.TPMCCFlushContext && w.primary != 0 && handle(input) == w.primary
	switch {
	case cc == tpm2.TPMCCSign:
		loaded, err := transientHandles(w.TPM)
		if err != nil {
			return nil, err
		}
		w.loadedAtSign = append(w.loadedAtSign, loaded)
	case primaryFlush:
		free := w.tpm.operations.mu.TryLock()
		if free {
			w.tpm.operations.mu.Unlock()
		}
		w.lockedAtFlush = append(w.lockedAtFlush, !free)
		if err := w.failFlush; err != nil {
			w.failFlush = nil
			return nil, err
		}
	}
	output, err := w.TPM.Send(input)
	if err != nil {
		return nil, err
	}
	accepted := binary.BigEndian.Uint32(output[tpmRCOffset:tpmRCOffset+4]) == 0
	switch {
	case cc == tpm2.TPMCCFlushContext && !accepted:
		w.refusedFlushes++
	case primaryFlush:
		w.primary = 0
	case cc == tpm2.TPMCCCreatePrimary && accepted && handle(input) == tpm2.TPMRHEndorsement:
		w.primary = handle(output)
	}
	return output, nil
}

// createWatchedIDevID mints an IDevID over a transport that watches it, and
// returns the transport with the result.
func createWatchedIDevID(t *testing.T, failFlush error) (*simHarness, *idevidWatchTransport, *TCG_CSR_IDEVID, error) {
	t.Helper()
	h := newIDevIDHarness(t)
	watch := &idevidWatchTransport{failFlush: failFlush}
	csr, err := watch.createIDevID(t, h)
	return h, watch, csr, err
}

// newIDevIDHarness provisions a simulator that is configured for an IDevID and
// holds none yet.
func newIDevIDHarness(t *testing.T) *simHarness {
	t.Helper()
	return newSimHarness(t, func(c *Config) {
		c.IDevID = &IDevIDConfig{
			CN:                 "device-id-001",
			Hash:               crypto.SHA256.String(),
			Handle:             0x81020000,
			KeyAlgorithm:       x509.RSA.String(),
			Manufacturer:       "ATT",
			Model:              "xkms-test-device",
			RSAConfig:          &store.RSAConfig{KeySize: 2048},
			Serial:             "SN-0000-0001",
			SignatureAlgorithm: x509.SHA256WithRSAPSS.String(),
		}
	})
}

// createIDevID mints an IDevID on h with w between it and the simulator.
func (w *idevidWatchTransport) createIDevID(t *testing.T, h *simHarness) (*TCG_CSR_IDEVID, error) {
	t.Helper()
	iak, err := h.TPM.IAKAttributes()
	require.NoError(t, err)
	ekPub, err := h.TPM.EKRSA()
	require.NoError(t, err)
	sim := h.TPM.transport
	require.Empty(t, loadedHandles(t, sim))

	w.TPM, w.tpm = sim, h.TPM
	h.TPM.transport = w
	defer func() { h.TPM.transport = sim }()
	_, csr, err := h.TPM.CreateIDevID(iak, selfSignedCertForKey(t, ekPub), nil)
	return csr, err
}

// TestCreateIDevID_FlushesThePrimaryBeforeTheLockIsFreed mints an IDevID. The
// CSR is signed after the operation lock is freed, so the primary key must be
// flushed under the lock, once only, and must not be loaded at a signature.
func TestCreateIDevID_FlushesThePrimaryBeforeTheLockIsFreed(t *testing.T) {
	h, watch, csr, err := createWatchedIDevID(t, nil)
	require.NoError(t, err)
	require.NotNil(t, csr)

	assert.Equal(t, []bool{true}, watch.lockedAtFlush, "the primary key must be flushed once, under the operation lock")
	require.NotEmpty(t, watch.loadedAtSign, "the CSR must be signed by the TPM")
	for i, loaded := range watch.loadedAtSign {
		assert.Empty(t, loaded, "signature %d: the primary key is still loaded", i)
	}
	assert.Zero(t, watch.refusedFlushes, "the primary key must be flushed once only")
	assert.Empty(t, loadedHandles(t, h.TPM.transport))
}

// TestCreateIDevID_FailedPrimaryFlush fails the first flush of the primary key
// and no other command. CreateIDevID must return the cause, sign no CSR, and
// flush the key before it frees the operation lock.
func TestCreateIDevID_FailedPrimaryFlush(t *testing.T) {
	h, watch, csr, err := createWatchedIDevID(t, errInjectedFlush)
	require.ErrorIs(t, err, errInjectedFlush)
	assert.Nil(t, csr)
	assert.Empty(t, watch.loadedAtSign, "no CSR may be signed while the primary key is loaded")
	assert.Equal(t, []bool{true, true}, watch.lockedAtFlush, "the failed flush must be tried again under the operation lock")
	assert.Zero(t, watch.refusedFlushes)
	assert.Empty(t, loadedHandles(t, h.TPM.transport), "the primary key stayed loaded")
	require.True(t, h.TPM.operations.mu.TryLock(), "the operation lock must be free again")
	h.TPM.operations.mu.Unlock()
}

// TestCreateIDevID_EarlyFailureRetriesThePrimaryFlush fails a command that
// follows the creation of the primary key, and then the first flush of that
// key. The flush must be tried again under the operation lock, and the caller
// must receive both causes.
func TestCreateIDevID_EarlyFailureRetriesThePrimaryFlush(t *testing.T) {
	for name, cc := range map[string]tpm2.TPMCC{
		"persisting fails": tpm2.TPMCCEvictControl,
		"Certify fails":    tpm2.TPMCCCertify,
	} {
		t.Run(name, func(t *testing.T) {
			h := newIDevIDHarness(t)
			watch := &idevidWatchTransport{failFlush: errInjectedFlush, refuse: map[tpm2.TPMCC]int{cc: 1}}
			csr, err := watch.createIDevID(t, h)
			require.ErrorIs(t, err, errInjectedCommand)
			require.ErrorIs(t, err, errInjectedFlush)
			assert.Nil(t, csr)
			assert.Equal(t, []bool{true, true}, watch.lockedAtFlush, "the failed flush must be tried again under the operation lock")
			assert.Zero(t, watch.refusedFlushes)
			assert.Empty(t, loadedHandles(t, h.TPM.transport), "the primary key stayed loaded")
			require.True(t, h.TPM.operations.mu.TryLock(), "the operation lock must be free again")
			h.TPM.operations.mu.Unlock()
		})
	}
}

// TestCreateIDevID_FailureDropsTheCacheOfTheEvictedKey replaces a cached IDevID
// with a distinct one and fails after the old key was evicted. IDevID must
// answer from the TPM, never with the key that is gone.
func TestCreateIDevID_FailureDropsTheCacheOfTheEvictedKey(t *testing.T) {
	tests := []struct {
		name    string
		watch   *idevidWatchTransport
		wantErr error
		// persisted is set when the new key replaced the old one.
		persisted bool
	}{
		{
			name:      "primary flush fails",
			watch:     &idevidWatchTransport{failFlush: errInjectedFlush},
			wantErr:   errInjectedFlush,
			persisted: true,
		},
		{
			// The first EvictControl removes the old key, the second persists
			// the new one.
			name:    "persisting fails",
			watch:   &idevidWatchTransport{refuse: map[tpm2.TPMCC]int{tpm2.TPMCCEvictControl: 2}},
			wantErr: errInjectedCommand,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newIDevIDHarness(t)
			_, err := (&idevidWatchTransport{}).createIDevID(t, h)
			require.NoError(t, err)
			evicted, err := h.TPM.IDevID()
			require.NoError(t, err)

			// The device string is part of the template the key derives from.
			h.TPM.config.DeviceString = "SN-0000-0002"
			_, err = tt.watch.createIDevID(t, h)
			require.ErrorIs(t, err, tt.wantErr)

			got, err := h.TPM.IDevID()
			if !tt.persisted {
				require.Error(t, err, "no IDevID is left in the TPM")
				return
			}
			require.NoError(t, err)
			_, public, err := h.TPM.ReadHandle(tpm2.TPMHandle(h.TPM.config.IDevID.Handle))
			require.NoError(t, err)
			detail, err := public.Parameters.RSADetail()
			require.NoError(t, err)
			unique, err := public.Unique.RSA()
			require.NoError(t, err)
			persistent, err := tpm2.RSAPub(detail, unique)
			require.NoError(t, err)
			assert.NotEqual(t, evicted, got, "IDevID returned the evicted key")
			assert.Equal(t, persistent, got)
		})
	}
}

// TestLoadKeyPair_AsksOnlyForThePasswordsItUses loads a key with passwords
// whose source fails. TPM2_Load proves the parent's password, so the key's is
// never asked for, and with a session of the caller's neither is the parent's.
func TestLoadKeyPair_AsksOnlyForThePasswordsItUses(t *testing.T) {
	h := newSimHarness(t, nil)
	created := childKeyAttrs(t, h, "load-auth", x509.ECDSA, types.KeyTypeSigning)
	_, err := h.TPM.CreateECDSA(created, h.Backend, true)
	require.NoError(t, err)
	private, err := h.Backend.Get(created, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	public, err := h.Backend.Get(created, store.FSEXT_PUBLIC_BLOB)
	require.NoError(t, err)

	loads := map[string]func(*types.KeyAttributes, *tpm2.Session) (*tpm2.LoadResponse, error){
		"LoadKeyPair": func(attrs *types.KeyAttributes, session *tpm2.Session) (*tpm2.LoadResponse, error) {
			return h.TPM.LoadKeyPair(attrs, session, h.Backend)
		},
		"LoadKeyPairFromBlobs": func(attrs *types.KeyAttributes, session *tpm2.Session) (*tpm2.LoadResponse, error) {
			return h.TPM.LoadKeyPairFromBlobs(attrs, session, public, private)
		},
	}
	parentAuth := tpm2.PasswordAuth(nil)
	tests := []struct {
		name             string
		unreadableParent bool
		session          *tpm2.Session
		wantErr          error
	}{
		{name: "key password"},
		{name: "key and parent password with a session", unreadableParent: true, session: &parentAuth},
		{name: "parent password without a session", unreadableParent: true, wantErr: ErrPlatformPasswordUnavailable},
	}
	for name, load := range loads {
		for _, tt := range tests {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				source := &mockTPMForPassword{unsealErr: errors.New("the password source is down")}
				unreadable := NewPlatformPassword(h.Logger, source, &types.KeyAttributes{CN: "unreadable"}, h.Backend)
				attrs := childKeyAttrs(t, h, "load-auth", x509.ECDSA, types.KeyTypeSigning)
				attrs.Password = unreadable
				if tt.unreadableParent {
					parent := *attrs.Parent
					parent.Password = unreadable
					attrs.Parent = &parent
				}

				loaded, err := load(attrs, tt.session)
				if tt.wantErr != nil {
					require.ErrorIs(t, err, tt.wantErr)
					return
				}
				require.NoError(t, err)
				h.TPM.Flush(loaded.ObjectHandle)
				assert.Zero(t, source.unsealCount.Load(), "the password source must not be asked")
			})
		}
	}
	require.Empty(t, loadedHandles(t, h.TPM.transport))
}

// TestProvisionOwner_ReadsThePolicyDigestUnderTheLock provisions an EK bound
// to the platform policy while the holder of the operation lock writes the
// cached digest: under -race a read without the lock is reported. The EK is
// bound to the live platform policy whether or not a digest is cached.
func TestProvisionOwner_ReadsThePolicyDigestUnderTheLock(t *testing.T) {
	digest := sha256.Sum256([]byte("platform policy"))
	for _, tt := range []struct {
		name   string
		digest []byte
	}{
		{name: "digest written under the lock", digest: digest[:]},
		{name: "no digest computed yet"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newUnprovisionedSimHarness(t, func(c *Config) {
				ek := *c.EK
				ek.PlatformPolicy = true
				c.EK = &ek
			})
			require.Empty(t, h.TPM.policyDigest.Buffer)

			unlock := h.TPM.lockSessions()
			done := make(chan error, 1)
			go func() {
				_, err := h.TPM.ProvisionOwner(nil)
				done <- err
			}()
			if tt.digest != nil {
				h.TPM.policyDigest = tpm2.TPM2BDigest{Buffer: tt.digest}
			}
			unlock()
			withinDeadline(t, "ProvisionOwner", func() error { return <-done })

			_, ekPublic, err := h.TPM.ReadHandle(tpm2.TPMHandle(h.TPM.config.EK.Handle))
			require.NoError(t, err)
			platform, err := h.TPM.PlatformPolicyDigest()
			require.NoError(t, err)
			assert.Equal(t, platform.Buffer, ekPublic.AuthPolicy.Buffer)
		})
	}
}

// pinSource unseals a fresh copy of pin each time, as a TPM does: the caller
// wipes the bytes it is given.
type pinSource struct {
	mockTPMForPassword
	pin string
}

// UnsealKey implements TrustedPlatformModule.
func (p *pinSource) UnsealKey(*types.KeyAttributes, store.KeyBackend) ([]byte, error) {
	return []byte(p.pin), nil
}

// TestLockForKey_PanicWhileTheParentLoads panics at each command that loads a
// storage parent which is not in the TPM, and at the session flush after the
// load. The lock must be free again, no session or object may stay loaded, the
// bytes of every TPM-backed password must be wiped, and the next operation must
// complete.
func TestLockForKey_PanicWhileTheParentLoads(t *testing.T) {
	f := newPolicyFixture(t)
	tpm := f.h.TPM
	sim := tpm.transport
	t.Cleanup(func() { tpm.transport = sim })
	// backed is a password a TPM unseals. Its source sends no command here, so
	// every command counted below loads the parent.
	backed := func(pin string) types.Password {
		return NewPlatformPassword(f.h.Logger, &pinSource{pin: pin},
			&types.KeyAttributes{CN: "source"}, f.h.Backend)
	}

	srk := *f.srk
	srk.Password = backed("platform-srk-pin")
	storage := &types.KeyAttributes{
		CN:            "panic-storage",
		KeyAlgorithm:  srk.KeyAlgorithm,
		KeyType:       types.KeyTypeStorage,
		Parent:        &srk,
		Password:      backed("storage-pin"),
		StoreType:     types.StoreTPM2,
		TPMAttributes: &types.TPMAttributes{Hierarchy: tpm2.TPMRHOwner},
	}
	require.NoError(t, tpm.CreateStorageKey(storage, f.h.Backend))
	private, err := f.h.Backend.Get(storage, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	public, err := f.h.Backend.Get(storage, store.FSEXT_PUBLIC_BLOB)
	require.NoError(t, err)
	storage.TPMAttributes.PrivateKeyBlob = private
	storage.TPMAttributes.BPublic = tpm2.BytesAs2B[tpm2.TPMTPublic](public)
	key := f.keyAttrs("panic-child", backed("child-pin"))
	key.Parent = storage
	_, err = tpm.CreateECDSA(key, f.h.Backend, true)
	require.NoError(t, err)
	require.NoError(t, signWith(f.h, key))

	loaded := loadedHandles(t, sim)
	locked := lockedBytesInUse(t)
	counter := &panicTransport{TPM: sim, panicAt: -1}
	tpm.transport = counter
	_, end, err := tpm.lockForKey(key)
	require.NoError(t, err)
	require.Greater(t, lockedBytesInUse(t), locked, "the operation must hold resolved passwords")
	end()
	require.Positive(t, counter.loadFlushes, "the parent's session must be flushed after the load")
	require.Greater(t, counter.sent, 1, "loading the parent must start a session and load the key")
	require.Equal(t, locked, lockedBytesInUse(t))

	for i := range counter.sent {
		tpm.transport = &panicTransport{TPM: sim, panicAt: i}
		require.PanicsWithValue(t, "panic beneath a TPM command", func() { _ = signWith(f.h, key) },
			"command %d: the panic must reach the caller", i)
		tpm.transport = sim
		require.Equal(t, loaded, loadedHandles(t, sim), "command %d: a session or an object stayed loaded", i)
		require.Equal(t, locked, lockedBytesInUse(t), "command %d: a resolved password was not wiped", i)
		require.NoError(t, runWithin(t, sealPanicTimeout, func() error { return signWith(f.h, key) }),
			"command %d: the operation after the recovered panic", i)
	}
}
