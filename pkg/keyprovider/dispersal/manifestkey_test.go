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

package dispersal

import (
	"context"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const suiteMLKEM768 = "ML-KEM-768/HKDF-SHA-256/AES-256-GCM"

// custodyBackend is a hardware backend whose custody report a test
// controls: it reports the key exportable, unknown or fails, whatever the
// caller's attributes say, and records the attributes its custody query and
// its ECDH are given.
type custodyBackend struct {
	KeyAgreementProvider
	custody types.KeyCustodyReport
	fail    bool

	mu          sync.Mutex
	custodyOf   []*types.KeyAttributes
	derivedWith []*types.KeyAttributes
}

func (b *custodyBackend) KeyCustody(_ context.Context, attrs *types.KeyAttributes) (types.KeyCustodyReport, error) {
	b.mu.Lock()
	b.custodyOf = append(b.custodyOf, cloneAttrs(attrs))
	b.mu.Unlock()
	if b.fail {
		return types.KeyCustodyReport{}, errBroken
	}
	return b.custody, nil
}

func (b *custodyBackend) DeriveKeyECDH(ctx context.Context, attrs *types.KeyAttributes, peer []byte, params *types.KDFParams) ([]byte, error) {
	b.mu.Lock()
	b.derivedWith = append(b.derivedWith, cloneAttrs(attrs))
	b.mu.Unlock()
	return b.KeyAgreementProvider.DeriveKeyECDH(ctx, attrs, peer, params)
}

// TestCustodyFromBackend is finding 1 of #3067 and findings 1 and 2 of
// #3103: the constructor takes the backend's record of the key's
// exportability, not the caller's, refuses any answer but an explicit
// non-exportable one outside software whatever the claims say, and fails
// closed when the backend gives none.
func TestCustodyFromBackend(t *testing.T) {
	soft, attrs, pub := softwareKey(t, elliptic.P256())
	require.False(t, attrs.Exportable, "the caller's attributes say the key is sealed")

	noReporter := struct{ types.KeyAgreementProvider }{hardwareBackend{soft}}
	_, ok := any(noReporter).(types.KeyCustodyReporter)
	require.False(t, ok)
	mk, err := NewBackendManifestKey(t.Context(), noReporter, attrs, pub, measuredCustody(pub))
	require.ErrorIs(t, err, ErrCustodyUnknown, "a backend that reports no custody gives no evidence")
	require.Nil(t, mk)

	for _, tc := range []struct {
		name string
		ka   *custodyBackend
		want error
	}{
		{"backend reports the key exportable", &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}, custody: hardwareReport(types.KeyExportable)}, ErrManifestKeyExportable},
		{"backend cannot report custody", &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}, fail: true}, ErrCustodyUnknown},
		{"backend has no evidence", &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}, custody: hardwareReport(types.KeyExportabilityUnknown)}, ErrCustodyUnknown},
		{"backend gives an empty report", &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}}, ErrCustodyUnknown},
		{"backend reports no storage class", &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}, custody: types.KeyCustodyReport{Exportability: types.KeyNonExportable}}, ErrCustodyUnknown},
		{"backend reports a storage class outside the vocabulary", &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}, custody: types.KeyCustodyReport{StorageClass: "hardware", Exportability: types.KeyNonExportable}}, ErrCustodyUnknown},
		{"backend reports the key in software", &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}, custody: types.KeyCustodyReport{StorageClass: types.StorageSoftware, Exportability: types.KeyNonExportable}}, ErrNotHardwareBacked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mk, err := NewBackendManifestKey(t.Context(), tc.ka, attrs, pub, measuredCustody(pub))
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, mk)
		})
	}

	// The custody query names the key object exactly as the ECDH does: the
	// PIV slot and the rest of the identity travel with it, not only the CN.
	slotted := cloneAttrs(attrs)
	slotted.PIVSlot = "9d"
	ka := &custodyBackend{KeyAgreementProvider: hardwareBackend{soft}, custody: hardwareReport(types.KeyNonExportable)}
	mk, err = NewBackendManifestKey(t.Context(), ka, slotted, pub, measuredCustody(pub))
	require.NoError(t, err, "a key measured non-exportable in hardware is accepted")
	require.NotNil(t, mk)
	require.Len(t, ka.custodyOf, 1)
	require.NotEmpty(t, ka.derivedWith)
	require.Equal(t, "9d", ka.custodyOf[0].PIVSlot)
	require.Equal(t, ka.derivedWith[0], ka.custodyOf[0], "custody is asked of the key the backend computes with")
}

// TestCustodyNeedsMeasuredClaims: a backend that reports its key sealed in
// hardware proves nothing by it. The key is refused unless claims about that
// very key say so, both of class measured.
// TestCustodyReportOutsideVocabularyIsUnknown: a report with a value outside
// either vocabulary is refused as unknown before the other value is judged,
// so an exportable report names the property only beside a valid storage
// class.
func TestCustodyReportOutsideVocabularyIsUnknown(t *testing.T) {
	soft, attrs, pub := softwareKey(t, elliptic.P256())
	for _, tc := range []struct {
		exportability types.KeyExportability
		storageClass  types.StorageClass
		want          error
	}{
		{types.KeyExportable, "hardware", ErrCustodyUnknown},
		{types.KeyExportable, "", ErrCustodyUnknown},
		{types.KeyExportabilityUnknown, types.StorageSoftware, ErrCustodyUnknown},
		{"sealed", types.StorageSoftware, ErrCustodyUnknown},
		{types.KeyExportable, types.StorageLocalHardware, ErrManifestKeyExportable},
		{types.KeyExportable, types.StorageLocalFirmware, ErrManifestKeyExportable},
		{types.KeyExportable, types.StorageConfidentialGuest, ErrManifestKeyExportable},
		{types.KeyExportable, types.StorageCloudKMS, ErrManifestKeyExportable},
		{types.KeyExportable, types.StorageCloudHSM, ErrManifestKeyExportable},
		{types.KeyExportable, types.StorageSoftware, ErrManifestKeyExportable},
	} {
		t.Run(fmt.Sprintf("exportability %q storage class %q", tc.exportability, tc.storageClass), func(t *testing.T) {
			ka := &custodyBackend{
				KeyAgreementProvider: hardwareBackend{soft},
				custody:              types.KeyCustodyReport{StorageClass: tc.storageClass, Exportability: tc.exportability},
			}
			mk, err := NewBackendManifestKey(t.Context(), ka, attrs, pub, measuredCustody(pub))
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, mk)
		})
	}
}

func TestCustodyNeedsMeasuredClaims(t *testing.T) {
	soft, attrs, pub := softwareKey(t, elliptic.P256())
	_, _, other := softwareKey(t, elliptic.P256())
	ka := hardwareBackend{soft}

	for _, tc := range []struct {
		name string
		edit func(*CustodyClaims)
		want error
	}{
		{"no claims", func(c *CustodyClaims) { *c = CustodyClaims{} }, ErrCustodyUnproven},
		{"claims that name no key", func(c *CustodyClaims) { c.key = nil }, ErrCustodyUnproven},
		{"claims about another key", func(c *CustodyClaims) { c.key = other }, ErrCustodyUnproven},
		{"exportability declared", func(c *CustodyClaims) { c.exportabilityClass = claims.ClassDeclared }, ErrCustodyUnproven},
		{"exportability endorsed", func(c *CustodyClaims) { c.exportabilityClass = claims.ClassEndorsed }, ErrCustodyUnproven},
		{"exportability without a class", func(c *CustodyClaims) { c.exportabilityClass = "" }, ErrCustodyUnproven},
		{"storage class declared", func(c *CustodyClaims) { c.storageClassClass = claims.ClassDeclared }, ErrCustodyUnproven},
		{"storage class endorsed", func(c *CustodyClaims) { c.storageClassClass = claims.ClassEndorsed }, ErrCustodyUnproven},
		{"storage class without a class", func(c *CustodyClaims) { c.storageClassClass = "" }, ErrCustodyUnproven},
		{"measured exportable", func(c *CustodyClaims) { c.exportability = types.KeyExportable }, ErrManifestKeyExportable},
		{"measured of unknown exportability", func(c *CustodyClaims) { c.exportability = types.KeyExportabilityUnknown }, ErrCustodyUnproven},
		{"measured in firmware", func(c *CustodyClaims) { c.storageClass = types.StorageLocalFirmware }, ErrNotHardwareBacked},
		{"measured in a cloud HSM", func(c *CustodyClaims) { c.storageClass = types.StorageCloudHSM }, ErrNotHardwareBacked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := measuredCustody(pub)
			tc.edit(&c)
			mk, err := NewBackendManifestKey(t.Context(), ka, attrs, pub, c)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, mk)
		})
	}
	_, err := NewBackendManifestKey(t.Context(), ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err, "the unedited claims are accepted")
}

// TestCustodyMissingValueIsUnproven: with both classes measured, a value that
// is empty, unknown or outside its vocabulary leaves the custody unproven,
// whatever the other value is; only a value that was measured and rules the
// key out names the property.
func TestCustodyMissingValueIsUnproven(t *testing.T) {
	_, _, pub := softwareKey(t, elliptic.P256())
	exportabilities := []struct {
		value types.KeyExportability
		want  error
	}{
		{types.KeyNonExportable, nil},
		{types.KeyExportable, ErrManifestKeyExportable},
		{types.KeyExportabilityUnknown, ErrCustodyUnproven},
		{"", ErrCustodyUnproven},
		{"sealed", ErrCustodyUnproven},
	}
	storageClasses := []struct {
		value types.StorageClass
		want  error
	}{
		{types.StorageLocalHardware, nil},
		{types.StorageLocalFirmware, ErrNotHardwareBacked},
		{types.StorageConfidentialGuest, ErrNotHardwareBacked},
		{types.StorageCloudKMS, ErrNotHardwareBacked},
		{types.StorageCloudHSM, ErrNotHardwareBacked},
		{types.StorageSoftware, ErrNotHardwareBacked},
		{"", ErrCustodyUnproven},
		{"hardware", ErrCustodyUnproven},
	}
	for _, e := range exportabilities {
		for _, s := range storageClasses {
			t.Run(fmt.Sprintf("exportability %q storage class %q", e.value, s.value), func(t *testing.T) {
				want := e.want
				if want == nil || errors.Is(s.want, ErrCustodyUnproven) {
					want = s.want
				}
				c := measuredCustody(pub)
				c.exportability, c.storageClass = e.value, s.value
				err := c.check("k", pub)
				if want == nil {
					require.NoError(t, err)
					return
				}
				require.ErrorIs(t, err, want)
			})
		}
	}
}

// storeTypeWriter is a hardware backend that writes to the attributes each
// call is given, as the TPM backend's DeriveKeyECDH writes StoreType.
type storeTypeWriter struct{ KeyAgreementProvider }

func (b storeTypeWriter) DeriveKeyECDH(ctx context.Context, attrs *types.KeyAttributes, peer []byte, params *types.KDFParams) ([]byte, error) {
	attrs.StoreType = types.ParseStoreType(string(attrs.StoreType))
	out, err := b.KeyAgreementProvider.DeriveKeyECDH(ctx, attrs, peer, params)
	return out, err
}

// TestManifestKeyBoundToItsBackendKey is finding 2 of #3067: reusing the
// caller's attributes for another key after construction does not redirect
// unwraps or Shred, and concurrent unwraps do not share the attributes the
// backend writes to.
func TestManifestKeyBoundToItsBackendKey(t *testing.T) {
	soft, attrs, pub := softwareKey(t, elliptic.P256())
	other := &types.KeyAttributes{
		CN:            "other-key",
		StoreType:     attrs.StoreType,
		KeyType:       types.KeyTypeSigning,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err := soft.GenerateKey(t.Context(), other)
	require.NoError(t, err)

	bk := &testBackend{KeyAgreementProvider: storeTypeWriter{hardwareBackend{soft}}}
	mk, err := NewBackendManifestKey(t.Context(), bk, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)
	m := disperse(t, p, objectIDTest, []byte("bound object"))

	// The caller reuses its attributes for the other key.
	attrs.CN = other.CN
	attrs.ECCAttributes.Curve = elliptic.P384()

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := reassemble(t.Context(), p, m)
			require.NoError(t, err, "unwraps still use the manifest key")
		})
	}
	wg.Wait()

	require.NoError(t, p.Shred(t.Context()))
	_, err = reassemble(t.Context(), p, m)
	require.ErrorIs(t, err, ErrShredded)
	_, err = soft.Signer(t.Context(), other)
	require.NoError(t, err, "Shred did not delete the key the caller's attributes now name")
	sealedAttrs := mk.callAttrs()
	_, err = soft.Signer(t.Context(), sealedAttrs)
	require.Error(t, err, "Shred deleted the manifest key")
}

// TestConcurrentHybridClaims is finding 3 of #3067: constructors racing for
// one ML-KEM key, some of which fail to claim their classical half, never
// give the key to two hybrid manifest keys.
func TestConcurrentHybridClaims(t *testing.T) {
	for range 20 {
		pq := newPQKey(t)
		taken, _, _ := backendKey(t, elliptic.P256())
		_, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: taken})
		require.NoError(t, err, "taken is a classical manifest key: a hybrid claim of it fails")

		var (
			wg   sync.WaitGroup
			wins atomic.Int32
		)
		for i := range 16 {
			classical := taken
			if i%2 == 0 {
				classical, _, _ = backendKey(t, elliptic.P256())
			}
			wg.Go(func() {
				if _, err := NewHybridManifestKey(pq, classical); err == nil {
					wins.Add(1)
				}
			})
		}
		wg.Wait()
		require.Equal(t, int32(1), wins.Load(), "exactly one hybrid key holds the ML-KEM key")
	}
}

// blockingDelete is a hardware backend whose DeleteKey blocks until
// released.
type blockingDelete struct {
	KeyAgreementProvider
	entered chan struct{}
	release chan struct{}
}

func (b blockingDelete) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.entered <- struct{}{}
	<-b.release
	return b.KeyAgreementProvider.DeleteKey(ctx, attrs)
}

// TestSecondShredHonoursContext is finding 6 of #3067: a Shred that waits
// for another's blocked backend deletion returns at its own deadline.
func TestSecondShredHonoursContext(t *testing.T) {
	soft, attrs, pub := softwareKey(t, elliptic.P256())
	bk := blockingDelete{KeyAgreementProvider: hardwareBackend{soft}, entered: make(chan struct{}), release: make(chan struct{})}
	mk, err := NewBackendManifestKey(t.Context(), bk, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteP256, ManifestKey: mk})
	require.NoError(t, err)

	first := make(chan error, 1)
	go func() { first <- p.Shred(t.Context()) }()
	<-bk.entered

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = p.Shred(ctx)
	require.ErrorIs(t, err, ErrShredInterrupted)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 5*time.Second, "the second Shred returned at its deadline")

	close(bk.release)
	require.NoError(t, <-first, "the first Shred destroys the key")
	require.NoError(t, p.Shred(t.Context()), "a later Shred sees the key destroyed")
}

// TestCanceledShredNeverDestroys is the fourth finding of #3103: a shred
// whose context has ended never starts the backend deletion, even when the
// destroy semaphore is free (the two cases of one select are both ready).
func TestCanceledShredNeverDestroys(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 500 {
		var st shredState
		calls := 0
		err := st.shred(ctx, func(context.Context) error { calls++; return nil })
		require.ErrorIs(t, err, ErrShredInterrupted)
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, calls, "no backend deletion under an ended context")
		require.True(t, st.isShredded(), "the key is shredded all the same")
	}
}

// blockingPQ is an ML-KEM key whose deletion blocks until released and,
// like a PKCS#11 deletion, ignores its context.
type blockingPQ struct {
	*pqKey
	entered chan struct{}
	release chan struct{}
}

func (k blockingPQ) Destroy(ctx context.Context) error {
	close(k.entered)
	<-k.release
	return k.pqKey.Destroy(ctx)
}

// countingDelete is a hardware backend that counts its key deletions.
type countingDelete struct {
	KeyAgreementProvider
	deletes atomic.Int32
}

func (b *countingDelete) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.deletes.Add(1)
	return b.KeyAgreementProvider.DeleteKey(ctx, attrs)
}

// TestHybridShredStopsAtDeadline: a hybrid shred whose context ends while
// the ML-KEM half is being deleted does not start the classical deletion;
// a retry deletes only the classical half.
func TestHybridShredStopsAtDeadline(t *testing.T) {
	soft, attrs, pub := softwareKey(t, elliptic.P256())
	ka := &countingDelete{KeyAgreementProvider: hardwareBackend{soft}}
	classical, err := NewBackendManifestKey(t.Context(), ka, attrs, pub, measuredCustody(pub))
	require.NoError(t, err)
	pq := blockingPQ{pqKey: newPQKey(t), entered: make(chan struct{}), release: make(chan struct{})}
	mk, err := NewHybridManifestKey(pq, classical)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- mk.Destroy(ctx) }()
	<-pq.entered
	cancel()
	close(pq.release)
	err = <-done
	require.ErrorIs(t, err, ErrShredInterrupted)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, pq.destroyed, "the ML-KEM deletion under way completes")
	require.Zero(t, ka.deletes.Load(), "no classical deletion after the context ended")

	require.NoError(t, mk.Destroy(t.Context()), "a retry finishes the shred")
	require.Equal(t, 1, pq.destroyed, "the deleted ML-KEM half is not deleted again")
	require.EqualValues(t, 1, ka.deletes.Load())
}

// TestCompletedShredSurvivesCanceledWait is the fourth finding of #3103: a
// destruction that completed is reported as done whatever the waiting
// shred's context does, and is never run again.
func TestCompletedShredSurvivesCanceledWait(t *testing.T) {
	var st shredState
	calls := 0
	destroy := func(context.Context) error { calls++; return nil }
	require.NoError(t, st.shred(t.Context(), destroy))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 500 {
		require.NoError(t, st.shred(ctx, destroy), "the key is destroyed: no ErrShredInterrupted")
	}
	require.Equal(t, 1, calls)

	// A shred that waits on a destroy in progress and whose context ends
	// after that destroy completed reports success.
	var st2 shredState
	st2.destroying = make(chan struct{}, 1)
	st2.destroying <- struct{}{}
	res := make(chan error, 1)
	ctx2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()
	go func() { res <- st2.shred(ctx2, destroy) }()
	st2.mu.Lock()
	close(st2.destroyedChan())
	st2.mu.Unlock()
	require.NoError(t, <-res, "a completed destruction is observed by the waiting shred")
	cancel2()
	require.Equal(t, 1, calls, "the waiting shred ran no destroy of its own")
}

// TestNoExportedDecapsulation is finding 7 of #3067: no manifest key type
// hands callers a decapsulation handle outside a Provider's lifecycle.
func TestNoExportedDecapsulation(t *testing.T) {
	for _, k := range []any{&BackendManifestKey{}, &HybridManifestKey{}, &PostQuantumManifestKey{}} {
		typ := reflect.TypeOf(k)
		for i := range typ.NumMethod() {
			m := typ.Method(i)
			require.NotEqual(t, "PrivateKey", m.Name, "%v exports PrivateKey", typ)
			require.False(t, m.Type.NumOut() > 0 && m.Type.Out(0).Implements(reflect.TypeFor[hpke.PrivateKey]()),
				"%v.%s hands out an HPKE private key", typ, m.Name)
		}
	}
}

// TestPostQuantumManifestKey is finding 5 of #3067: a pure ML-KEM suite of
// the configured set wraps under a lone hardware ML-KEM key, opens through
// it, and is unreadable after Shred destroys it.
func TestPostQuantumManifestKey(t *testing.T) {
	pq := newPQKey(t)
	mk, err := NewPostQuantumManifestKey(pq)
	require.NoError(t, err)
	p, err := New(t.Context(), Config{Suite: suiteMLKEM768, ManifestKey: mk})
	require.NoError(t, err)
	require.Equal(t, suiteMLKEM768, p.Suite().String())

	data := []byte("post-quantum dispersed object")
	m := disperse(t, p, objectIDTest, data)
	got, err := reassemble(t.Context(), p, m)
	require.NoError(t, err)
	require.Equal(t, data, got)

	_, err = New(t.Context(), Config{Suite: "ML-KEM-1024/HKDF-SHA-256/AES-256-GCM", ManifestKey: mk})
	require.ErrorIs(t, err, ErrSuiteMismatch, "an ML-KEM-768 key under an ML-KEM-1024 suite")
	_, err = New(t.Context(), Config{Suite: suiteMLKEM768, RequireHybrid: true, ManifestKey: mk})
	require.ErrorIs(t, err, ErrHybridRequired)

	_, err = NewPostQuantumManifestKey(pq)
	require.ErrorIs(t, err, ErrManifestKeyShared, "one ML-KEM key backs one manifest key")
	classical, _, _ := backendKey(t, elliptic.P256())
	_, err = NewHybridManifestKey(pq, classical)
	require.ErrorIs(t, err, ErrManifestKeyShared, "nor is it a hybrid half")

	require.NoError(t, p.Shred(t.Context()))
	require.Equal(t, 1, pq.destroyed)
	_, err = reassemble(t.Context(), p, m)
	require.ErrorIs(t, err, ErrShredded)
	_, err = hpke.Open(mustMLKEMPriv(t, pq), hpke.HKDFSHA256(), hpke.AES256GCM(), p.info(purposeObjectKey, objectIDTest, 0), m.wrappedKey)
	require.Error(t, err, "the destroyed key opens nothing")

	soft := newPQKey(t)
	soft.software = true
	_, err = NewPostQuantumManifestKey(soft)
	require.ErrorIs(t, err, ErrNotHardwareBacked)

	half := newPQKey(t)
	_, err = NewHybridManifestKey(half, classical)
	require.NoError(t, err)
	_, err = NewPostQuantumManifestKey(half)
	require.ErrorIs(t, err, ErrManifestKeyShared, "a hybrid half is not a lone manifest key")
}

func mustMLKEMPriv(t *testing.T, pq *pqKey) hpke.PrivateKey {
	t.Helper()
	priv, err := hpke.NewMLKEMPrivateKey(pq)
	require.NoError(t, err)
	return priv
}
