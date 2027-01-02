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

//go:build tpm_simulator
// +build tpm_simulator

package tpm2

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-xkms/pkg/pintpm2"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// reconnect installs the simulator's transport again, as Open does when it
// reconnects to the same provisioned TPM: the transport is replaced and
// what was cached from the old one is dropped.
func reconnect(h *simHarness) {
	h.TPM.installTransport(h.TPM.transport, h.TPM.simulator, h.TPM.conn, h.TPM.device)
}

// TestReopen_AttestationResolvesTheIAK: after a reconnect to the same
// provisioned TPM, Quote and CertifyKey resolve the IAK themselves rather
// than report it absent until another caller warms the cache (#3348).
func TestReopen_AttestationResolvesTheIAK(t *testing.T) {
	h := newSimHarness(t, nil)
	require.NotNil(t, h.TPM.iakAttrs)

	reconnect(h)
	require.Nil(t, h.TPM.iakAttrs, "a reconnect drops the cached IAK")
	quote, err := h.TPM.Quote([]uint{0}, []byte("reopen-quote-nonce"))
	require.NoError(t, err, "Quote right after a reconnect")
	require.NotEmpty(t, quote.Signature)

	reconnect(h)
	srkAttrs, err := h.TPM.SSRKAttributes()
	require.NoError(t, err)
	result, err := h.TPM.CertifyKey(srkAttrs, []byte("reopen-certify-nonce"), h.Backend)
	require.NoError(t, err, "CertifyKey right after a reconnect")
	require.NotNil(t, result)
}

// TestReopen_RebindsThePlatformKeyStore: a TPM reopened onto one holding a
// different SRK at the configured handle does not take back the attached
// store's SRK of the old TPM: PlatformSRKAttributes names the SRK the TPM
// now holds, and the store's auth is no longer confirmed (#3348).
func TestReopen_RebindsThePlatformKeyStore(t *testing.T) {
	h := newEnrollHarness(t)
	attached := newPlatformKeyStore(t, h)
	require.NoError(t, attached.EnrollPlatformSRK("", "operator-pin-old"))
	h.TPM.SetPlatformKeyStore(attached)
	before, err := h.TPM.PlatformSRKAttributes()
	require.NoError(t, err)
	oldName := append([]byte(nil), before.TPMAttributes.Name.Buffer...)

	// The TPM now holds a different SRK at the same handle, as a different
	// TPM reached on the new transport would.
	srkHandle := tpm2.TPMHandle(h.TPM.config.PlatformSRK.SRKHandle)
	replaceSRK(t, h, srkHandle)
	newName, _, err := h.TPM.ReadHandle(srkHandle)
	require.NoError(t, err)
	require.NotEqual(t, oldName, newName.Buffer, "precondition: a different SRK at the handle")

	reconnect(h)
	after, err := h.TPM.PlatformSRKAttributes()
	require.NoError(t, err)
	require.Equal(t, newName.Buffer, after.TPMAttributes.Name.Buffer,
		"PlatformSRKAttributes restored the old TPM's SRK name from the attached store")
	require.False(t, attached.IsAuthReady(), "the old SRK's auth is not confirmed for the new one")
}

// replaceSRK evicts the persistent object at handle and persists there a
// storage primary of another template, so the handle names a different SRK.
func replaceSRK(t *testing.T, h *simHarness, handle tpm2.TPMHandle) {
	t.Helper()
	tr := h.TPM.transport
	name, _, err := h.TPM.ReadHandle(handle)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: handle, Name: name},
		PersistentHandle: handle,
	}.Execute(tr)
	require.NoError(t, err)

	primary, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(tr)
	require.NoError(t, err)
	defer h.TPM.Flush(primary.ObjectHandle)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name},
		PersistentHandle: handle,
	}.Execute(tr)
	require.NoError(t, err)
}

// enrolledStore attaches to h's TPM a platform key store whose SRK is
// enrolled under pin.
func enrolledStore(t *testing.T, h *simHarness, pin string) *PlatformKeyStore {
	t.Helper()
	pks := newPlatformKeyStore(t, h)
	require.NoError(t, pks.EnrollPlatformSRK("", pin))
	h.TPM.SetPlatformKeyStore(pks)
	return pks
}

func fido2PINHash(pin string) []byte {
	d := sha256.Sum256([]byte(pin))
	return d[:16]
}

// TestReopen_VoidsThePINCredentials: a reconnect, even to the same TPM,
// voids the PIN the store's PIN backend confirmed and its cached FIDO2
// hash: the Name of the SRK covers only its public area, so the old PIN
// proves nothing for the SRK now reached. The store's PIN backend after the
// rebind has confirmed nothing, the one a caller kept from before it
// refuses the old hash too, and the PIN verifies again against the TPM
// (#3348).
func TestReopen_VoidsThePINCredentials(t *testing.T) {
	h := newEnrollHarness(t)
	pks := enrolledStore(t, h, "operator-pin")
	held := pks.PINBackend().(*pintpm2.TPM2Backend)
	require.True(t, held.VerifyFIDO2Hash(fido2PINHash("operator-pin")), "precondition")

	reconnect(h)
	require.False(t, pks.IsAuthReady())
	require.False(t, held.VerifyFIDO2Hash(fido2PINHash("operator-pin")),
		"a PIN backend kept from before the rebind accepts the old FIDO2 hash")

	pin := pks.PINBackend().(*pintpm2.TPM2Backend)
	require.NotSame(t, held, pin, "the rebind kept the PIN backend that confirmed the old PIN")
	require.False(t, pin.UserPINSet(), "the PIN is reported set before it is verified against this TPM")
	require.False(t, pin.VerifyFIDO2Hash(fido2PINHash("operator-pin")),
		"the FIDO2 hash confirmed against the old transport's SRK is still accepted")

	require.NoError(t, pin.VerifyUserPIN("operator-pin"))
	require.True(t, pin.UserPINSet(), "a verified PIN is not confirmed again")
	require.True(t, pin.VerifyFIDO2Hash(fido2PINHash("operator-pin")), "a verified PIN's FIDO2 hash is not accepted")
	require.True(t, pks.IsAuthReady())
}

// TestReopen_VoidsEveryVerifierOverTheStore: the PIN selector builds its own
// PIN backend over the platform store (pinselect.Select and buildGoverning
// call pintpm2.NewTPM2Backend on it), which the store does not hold and so
// cannot close on a rebind. Such a verifier refuses the old PIN's FIDO2 hash
// and stops reporting the PIN set after a reconnect, and a PIN change made
// through the store's own backend voids its hash as well (#3348 finding 1).
func TestReopen_VoidsEveryVerifierOverTheStore(t *testing.T) {
	h := newEnrollHarness(t)
	pks := enrolledStore(t, h, "operator-pin")
	selected := pintpm2.NewTPM2Backend(pks)
	require.NoError(t, selected.VerifyUserPIN("operator-pin"))
	require.True(t, selected.VerifyFIDO2Hash(fido2PINHash("operator-pin")), "precondition")

	reconnect(h)
	require.False(t, selected.VerifyFIDO2Hash(fido2PINHash("operator-pin")),
		"a verifier the store does not hold accepts the old FIDO2 hash after a rebind")
	require.False(t, selected.UserPINSet(), "a verifier the store does not hold reports the PIN set after a rebind")

	require.NoError(t, selected.VerifyUserPIN("operator-pin"))
	require.True(t, selected.VerifyFIDO2Hash(fido2PINHash("operator-pin")))
	own := pks.PINBackend().(*pintpm2.TPM2Backend)
	require.NoError(t, own.ChangeUserPIN("operator-pin", "replacement-pin"))
	require.False(t, selected.VerifyFIDO2Hash(fido2PINHash("operator-pin")),
		"a verifier accepts a PIN changed through another backend over the same store")
	require.True(t, own.VerifyFIDO2Hash(fido2PINHash("replacement-pin")))
}

// TestReopen_ReverifyRestoresTheSRKParentAuth: a rebind clears the enrolled
// SRK's password with the rest of its credentials, and the PIN verified again
// against the SRK is its parent authorization once more: a child of the SRK
// is created after the reconnect, and the cached password is the PIN
// (#3348 finding 6). A PIN change installs the new value the same way.
func TestReopen_ReverifyRestoresTheSRKParentAuth(t *testing.T) {
	h := newEnrollHarness(t)
	pks := enrolledStore(t, h, "operator-pin")

	reconnect(h)
	require.NoError(t, pks.VerifyAuth("operator-pin"))
	requireSRKPassword(t, pks, "operator-pin")

	child := &types.KeyAttributes{
		CN:                 "child-after-reconnect",
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.RSA,
		KeyType:            types.KeyTypeAttestation,
		Parent:             pks.SRKAttributes(),
		StoreType:          types.StoreTPM2,
		SignatureAlgorithm: x509.SHA256WithRSA,
		RSAAttributes:      &types.RSAAttributes{KeySize: 2048},
		TPMAttributes:      &types.TPMAttributes{Hierarchy: tpm2.TPMRHOwner},
	}
	_, err := h.TPM.CreateRSA(child, nil, false)
	require.NoError(t, err, "a child of the SRK cannot be created after the PIN was verified again")

	require.NoError(t, pks.ChangeAuth("operator-pin", "replacement-pin"))
	requireSRKPassword(t, pks, "replacement-pin")
}

// requireSRKPassword asserts the store's cached SRK password is want.
func requireSRKPassword(t *testing.T, pks *PlatformKeyStore, want string) {
	t.Helper()
	pw := pks.SRKAttributes().Password
	require.NotNil(t, pw, "the SRK carries no password")
	got := pw.Bytes()
	require.Equal(t, want, string(got), "the SRK's cached password is not the verified PIN")
}

// TestReopen_RebuildsTheSRKAttributes: the store's SRK attributes after a
// rebind carry nothing of the old SRK but what the TPM and configuration
// give: no encoded public key, auth value or hierarchy auth of the old
// one. The pointer is kept, so its holders see the rebuilt fields (#3348).
func TestReopen_RebuildsTheSRKAttributes(t *testing.T) {
	h := newEnrollHarness(t)
	pks := enrolledStore(t, h, "operator-pin")
	attrs := pks.SRKAttributes()
	soAuth, err := types.NewPassword([]byte("so-pin"))
	require.NoError(t, err)
	attrs.TPMAttributes.HierarchyAuth = soAuth
	oldPW := attrs.Password
	require.NotNil(t, oldPW, "precondition: the enrolled SRK carries its auth value")
	attrs.TPMAttributes.PublicKeyBytes = []byte("old-srk-public-key")

	srkHandle := tpm2.TPMHandle(h.TPM.config.PlatformSRK.SRKHandle)
	replaceSRK(t, h, srkHandle)
	newName, _, err := h.TPM.ReadHandle(srkHandle)
	require.NoError(t, err)
	reconnect(h)

	require.Same(t, attrs, pks.SRKAttributes())
	require.Nil(t, attrs.Password, "the old SRK's auth value is offered for the new one")
	require.Empty(t, oldPW.Bytes(), "the old SRK's auth value is not wiped")
	require.Nil(t, attrs.TPMAttributes.HierarchyAuth, "the old hierarchy auth is kept")
	require.Empty(t, soAuth.Bytes(), "the old hierarchy auth is not wiped")
	require.Nil(t, attrs.TPMAttributes.PublicKeyBytes, "the old SRK's encoded public key is kept")
	require.Equal(t, newName.Buffer, attrs.TPMAttributes.Name.Buffer)
	srk, err := h.TPM.PlatformSRKAttributes()
	require.NoError(t, err)
	require.Nil(t, srk.Password)
}

// failingSend fails the next fails commands with an I/O error, then
// forwards to inner.
type failingSend struct {
	inner transport.TPM
	fails int
}

func (f *failingSend) Send(cmd []byte) ([]byte, error) {
	if f.fails > 0 {
		f.fails--
		return nil, errors.New("tpm i/o fault")
	}
	return f.inner.Send(cmd)
}

// TestReopen_SRKReadFaultIsNotAbsence: a rebind whose SRK read fails on an
// I/O fault reports it through Open and leaves the store's provisioning
// standing; PIN verification reports the fault rather than "no PIN", and
// the store recovers once the SRK reads again (#3348).
func TestReopen_SRKReadFaultIsNotAbsence(t *testing.T) {
	h := newEnrollHarness(t)
	pks := enrolledStore(t, h, "operator-pin")
	sim := currentTransport(h.TPM)

	err := h.TPM.installTransport(&failingSend{inner: sim, fails: 1}, h.TPM.simulator, h.TPM.conn, h.TPM.device)
	require.ErrorContains(t, err, "tpm i/o fault", "the SRK read fault is not reported")
	require.True(t, pks.IsProvisioned(), "an unread SRK is reported absent")

	require.NoError(t, pks.VerifyAuth("operator-pin"), "the store does not recover once the SRK reads")
	require.True(t, pks.IsProvisioned())
	require.True(t, pks.IsAuthReady())

	// Only a TPM answering that the handle is empty makes the SRK absent.
	srkHandle := tpm2.TPMHandle(h.TPM.config.PlatformSRK.SRKHandle)
	name, _, err := h.TPM.ReadHandle(srkHandle)
	require.NoError(t, err)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: srkHandle, Name: name},
		PersistentHandle: srkHandle,
	}.Execute(sim)
	require.NoError(t, err)
	require.NoError(t, h.TPM.installTransport(sim, h.TPM.simulator, h.TPM.conn, h.TPM.device))
	require.False(t, pks.IsProvisioned())
}

// TestOpen_RebindFailureIsTyped: an open whose new TPM does not answer the
// read of the SRK has replaced the transport. Its error says that the key
// store is not bound, names the cause, and the store binds on its next use.
func TestOpen_RebindFailureIsTyped(t *testing.T) {
	h := newEnrollHarness(t)
	pks := enrolledStore(t, h, "operator-pin")
	next := &failingSend{inner: currentTransport(h.TPM), fails: 1}

	err := h.TPM.installTransport(next, h.TPM.simulator, h.TPM.conn, h.TPM.device)
	require.ErrorIs(t, err, ErrPlatformKeyStoreNotInitialized)
	require.ErrorContains(t, err, "tpm i/o fault")
	require.Same(t, next, currentTransport(h.TPM), "the transport was not replaced")

	require.NoError(t, pks.VerifyAuth("operator-pin"), "the store does not bind on its next use")
	require.True(t, pks.IsAuthReady())
}

// reopenMidQuery runs reopen before the first command it forwards, so a
// query that began on the old transport finishes after Open replaced it.
type reopenMidQuery struct {
	inner  transport.TPM
	reopen func()
}

func (r *reopenMidQuery) Send(cmd []byte) ([]byte, error) {
	if f := r.reopen; f != nil {
		r.reopen = nil
		f()
	}
	return r.inner.Send(cmd)
}

// sendCounter counts the commands sent on the transport it wraps.
type sendCounter struct {
	inner transport.TPM
	sends int
}

func (c *sendCounter) Send(cmd []byte) ([]byte, error) {
	c.sends++
	return c.inner.Send(cmd)
}

// TestReopen_InFlightCapabilityQueryIsNotServedForTheNewTPM: a capability
// query that read the replaced TPM and published its answer after Open
// installed the new transport does not answer for the new TPM: the next
// query asks the new TPM (#3348).
func TestReopen_InFlightCapabilityQueryIsNotServedForTheNewTPM(t *testing.T) {
	h := newSimHarness(t, nil)
	sim := h.TPM.transport
	t.Cleanup(func() { h.TPM.transport = sim })

	for name, query := range map[string]func() error{
		"Capabilities": func() error { _, err := h.TPM.Capabilities(); return err },
		"SupportedRSAKeyBits": func() error {
			if len(h.TPM.SupportedRSAKeyBits()) == 0 {
				return errors.New("no RSA key sizes")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			replacement := &sendCounter{inner: sim}
			h.TPM.transport = &reopenMidQuery{inner: sim, reopen: func() {
				h.TPM.installTransport(replacement, h.TPM.simulator, h.TPM.conn, h.TPM.device)
			}}
			require.NoError(t, query(), "the in-flight query")
			require.Same(t, replacement, currentTransport(h.TPM), "precondition: the transport was replaced mid-query")

			replacement.sends = 0
			require.NoError(t, query())
			require.NotZero(t, replacement.sends,
				"the answer read from the replaced TPM was served for the new one")
		})
	}
}

// TestReopen_ReleasesCacheOwnedPasswords: the IAK and IDevID attributes the
// cache rebuilt from configuration own an enclave-backed password. A
// reconnect keeps it while the key is the same (a retained signer still
// uses it, and the rebuild reuses it), and releases it once the handle
// holds another key, so reopens never strand locked memory (#3348).
// Attributes a caller supplied stay the caller's to release.
func TestReopen_ReleasesCacheOwnedPasswords(t *testing.T) {
	h := newDelegationHarness(t, func(c *Config) {
		c.IAK.Password = secrettest.Literal(t, []byte("iak-auth"))
		c.IDevID.Password = secrettest.Literal(t, []byte("idevid-auth"))
	})

	h.TPM.iakAttrs, h.TPM.idevidAttrs = nil, nil
	iak, err := h.TPM.IAKAttributes()
	require.NoError(t, err)
	idevid, err := h.TPM.IDevIDAttributes()
	require.NoError(t, err)
	require.Equal(t, []byte("iak-auth"), iak.Password.Bytes())
	require.Equal(t, []byte("idevid-auth"), idevid.Password.Bytes())

	// A signer built from the IDevID before a reconnect to the same TPM
	// keeps a working password, and the rebuild reuses it rather than
	// allocate another.
	for range 3 {
		reconnect(h.simHarness)
		require.Equal(t, []byte("idevid-auth"), idevid.Password.Bytes(),
			"a reconnect cleared the password a retained signer uses")
		again, err := h.TPM.IDevIDAttributes()
		require.NoError(t, err)
		require.Same(t, idevid, again, "the rebuild allocated another password for the same key")
		againIAK, err := h.TPM.IAKAttributes()
		require.NoError(t, err)
		require.Same(t, iak, againIAK)
	}

	// When the handle holds another key the old password is released.
	idevid.TPMAttributes.Name = tpm2.TPM2BName{Buffer: []byte("another-key")}
	reconnect(h.simHarness)
	rebuilt, err := h.TPM.IDevIDAttributes()
	require.NoError(t, err)
	require.NotSame(t, idevid, rebuilt)
	require.Empty(t, idevid.Password.Bytes(), "the password of a key the TPM no longer holds is kept")
	require.Equal(t, []byte("idevid-auth"), rebuilt.Password.Bytes())
	require.Same(t, rebuilt, h.TPM.cacheOwnedIDevID)

	// A caller's attributes installed in the cache are not the cache's.
	callerPW, err := types.NewPassword([]byte("caller-auth"))
	require.NoError(t, err)
	t.Cleanup(callerPW.Clear)
	h.TPM.iakAttrs = &types.KeyAttributes{Password: callerPW}
	reconnect(h.simHarness)
	require.Equal(t, []byte("caller-auth"), callerPW.Bytes(), "a caller-owned password is left alone")
}

// TestReopen_LAKPasswordIsNotStranded: the LAK attributes LAKAttributes
// rebuilds own the password applyLAKConfig allocates; repeated reconnects
// reuse it for the same key rather than allocate another each time, and a
// different key at the handle releases it (#3348).
func TestReopen_LAKPasswordIsNotStranded(t *testing.T) {
	h := newLAKHarness(t)
	_, err := h.TPM.CreateLAK(nil, h.Backend, false)
	require.NoError(t, err)
	h.TPM.config.LAK.Password = secrettest.Literal(t, []byte("lak-auth"))

	reconnect(h)
	lak, err := h.TPM.LAKAttributes()
	require.NoError(t, err)
	require.Equal(t, []byte("lak-auth"), lak.Password.Bytes())
	require.Same(t, lak, h.TPM.cacheOwnedLAK)
	for range 3 {
		reconnect(h)
		again, err := h.TPM.LAKAttributes()
		require.NoError(t, err)
		require.Same(t, lak, again, "a reconnect allocated another LAK password")
	}

	lak.TPMAttributes.Name = tpm2.TPM2BName{Buffer: []byte("another-key")}
	reconnect(h)
	rebuilt, err := h.TPM.LAKAttributes()
	require.NoError(t, err)
	require.NotSame(t, lak, rebuilt)
	require.Empty(t, lak.Password.Bytes(), "the replaced LAK's password is stranded")
}

// TestReopen_ActivateCredentialKeepsTheEndorsementAuth proves a persistent
// EK read back after a reconnect carries the endorsement hierarchy
// authorization the dropped EK held: the TPM's public area has none, and
// without it ActivateCredential authorizes the endorsement hierarchy with
// an empty secret and fails on a TPM whose hierarchy has one.
func TestReopen_ActivateCredentialKeepsTheEndorsementAuth(t *testing.T) {
	h := newSimHarness(t, nil)

	// Provision(nil) leaves the endorsement hierarchy with empty auth.
	const endorsementAuth = "endorsement-auth-3348"
	next, err := types.NewPassword([]byte(endorsementAuth))
	require.NoError(t, err)
	t.Cleanup(next.Clear)
	endorsement := tpm2.TPMRHEndorsement
	require.NoError(t, h.TPM.SetHierarchyAuth(nil, next, &endorsement))
	// Install records the SO PIN on the cached EK the same way.
	ekAttrs, err := h.TPM.EKAttributes()
	require.NoError(t, err)
	replaceHierarchyAuth(ekAttrs, next)

	reconnect(h)
	require.Nil(t, h.TPM.ekAttrs, "a reconnect drops the cached EK")

	ekPub, err := h.TPM.EKRSA()
	require.NoError(t, err)
	iakAttrs, err := h.TPM.IAKAttributes()
	require.NoError(t, err)
	_, iakTPMPub, err := h.TPM.ReadHandle(iakAttrs.TPMAttributes.Handle)
	require.NoError(t, err)
	iak2B := tpm2.New2B(iakTPMPub)

	secret := []byte("reopen-activation-secret-32bytes")
	blob, encSecret, _, err := h.TPM.MakeCredentialWithExternalEK(
		selfSignedCertForKey(t, ekPub), iak2B.Bytes(), secret)
	require.NoError(t, err)

	recovered, err := h.TPM.ActivateCredential(blob, encSecret)
	require.NoError(t, err, "ActivateCredential right after a reconnect")
	require.Equal(t, secret, recovered)

	// TPM2_Clear resets the endorsement authorization: nothing is kept.
	require.NoError(t, h.TPM.Clear(nil))
	require.Nil(t, h.TPM.reopenEKAuth, "a clear forgets the endorsement authorization")
}

// TestReopen_AccessorsResolveTheKeys proves EK, IAK and LAK resolve their
// public keys on a cache miss: a reconnect drops the cache, and a provisioned
// key must not read as uninitialized until another caller warms it. A key
// the TPM confirms absent still reads as uninitialized.
func TestReopen_AccessorsResolveTheKeys(t *testing.T) {
	h := newLAKHarness(t)
	_, err := h.TPM.LAK()
	require.ErrorIs(t, err, ErrLAKNotInitialized, "an absent LAK")
	_, err = h.TPM.CreateLAK(nil, h.Backend, false)
	require.NoError(t, err)

	reconnect(h)
	require.Nil(t, h.TPM.ekAttrs)
	require.Nil(t, h.TPM.iakAttrs)
	require.Nil(t, h.TPM.lakAttrs)
	ek, err := h.TPM.EK()
	require.NoError(t, err, "EK right after a reconnect")
	require.NotNil(t, ek)
	iak, err := h.TPM.IAK()
	require.NoError(t, err, "IAK right after a reconnect")
	require.NotNil(t, iak)
	lak, err := h.TPM.LAK()
	require.NoError(t, err, "LAK right after a reconnect")
	require.NotNil(t, lak)
}

// TestReopen_MissingParentEKIsNotAMissingIAK: the IAK reads back after a
// reconnect, and the EK that is its parent does not (TPM_RC_HANDLE at the
// EK's handle). CertifyKey and IAK report the parent's absence as a fault,
// never as an unprovisioned IAK (#3348 finding 9).
func TestReopen_MissingParentEKIsNotAMissingIAK(t *testing.T) {
	h := newSimHarness(t, nil)
	srkAttrs, err := h.TPM.SSRKAttributes()
	require.NoError(t, err)

	reconnect(h)
	h.TPM.config.EK.Handle = 0x81000ffe
	_, err = h.TPM.CertifyKey(srkAttrs, []byte("parent-ek-nonce"), h.Backend)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrIAKNotProvisioned, "a missing parent EK is reported as a missing IAK")
	require.ErrorIs(t, err, tpmRCHandle, "the parent's TPM_RC_HANDLE is lost")

	_, err = h.TPM.IAK()
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrIAKNotInitialized, "a missing parent EK is reported as an uninitialized IAK")
}

// TestReopen_QuoteKeepsTheIAKsBank: the IAK's configured hash differs from
// the TPM's top-level one. The IAK rebuilt after a reconnect names the same
// hash, which Quote uses as its PCR bank, as the provisioned one, and the
// quote selects that bank (#3348 finding 11).
func TestReopen_QuoteKeepsTheIAKsBank(t *testing.T) {
	h := newSimHarness(t, func(c *Config) {
		c.Hash = "SHA-384"
		c.IAK.Hash = "SHA-256"
	})
	before, err := h.TPM.IAKAttributes()
	require.NoError(t, err)
	require.Equal(t, tpm2.TPMAlgSHA256, before.TPMAttributes.HashAlg, "precondition")

	reconnect(h)
	after, err := h.TPM.IAKAttributes()
	require.NoError(t, err)
	require.Equal(t, tpm2.TPMAlgSHA256, after.TPMAttributes.HashAlg,
		"the IAK rebuilt after a reconnect names the TPM's top-level hash")
	require.Equal(t, crypto.SHA256, after.Hash)
	_, err = h.TPM.Quote([]uint{0}, []byte("bank-quote-nonce"))
	require.NoError(t, err)
}

// TestReopen_IAKReadFaultIsNotAbsence proves a fault reading the IAK after a
// reconnect is reported as that fault, never as an unprovisioned IAK: only
// TPM_RC_HANDLE confirms the key is absent.
func TestReopen_IAKReadFaultIsNotAbsence(t *testing.T) {
	h := newSimHarness(t, nil)
	srkAttrs, err := h.TPM.SSRKAttributes()
	require.NoError(t, err)
	sim := currentTransport(h.TPM)
	fault := func() {
		require.NoError(t, h.TPM.installTransport(&failingSend{inner: sim, fails: 1},
			h.TPM.simulator, h.TPM.conn, h.TPM.device))
	}

	fault()
	_, err = h.TPM.Quote([]uint{0}, []byte("fault-quote-nonce"))
	require.ErrorContains(t, err, "tpm i/o fault", "Quote")
	require.NotErrorIs(t, err, ErrNotInitialized)

	fault()
	_, err = h.TPM.CertifyKey(srkAttrs, []byte("fault-certify-nonce"), h.Backend)
	require.ErrorContains(t, err, "tpm i/o fault", "CertifyKey")
	require.NotErrorIs(t, err, ErrIAKNotProvisioned)

	fault()
	_, err = h.TPM.ActivateCredential([]byte("blob"), []byte("secret"))
	require.ErrorContains(t, err, "tpm i/o fault", "ActivateCredential")

	fault()
	_, err = h.TPM.IAK()
	require.ErrorContains(t, err, "tpm i/o fault", "IAK")
	require.NotErrorIs(t, err, ErrIAKNotInitialized)

	fault()
	_, err = h.TPM.EK()
	require.ErrorContains(t, err, "tpm i/o fault", "EK")
	require.NotErrorIs(t, err, ErrEKNotInitialized)

	reconnect(h)
	_, err = h.TPM.Quote([]uint{0}, []byte("fault-quote-nonce"))
	require.NoError(t, err, "Quote once the TPM reads again")
}
