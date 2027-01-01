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

//go:build pkcs11

// Package pkcs11 provides a PKCS#11-backed PIV certificate storage adapter.
//
// This adapter delegates certificate CRUD operations to hardware.PKCS11CertStorage,
// mapping PIV slot identifiers to CKA_ID byte values per NIST SP 800-73-5.
// It uses the shared SessionPool so there is no double-initialization of the
// PKCS#11 library.
package pkcs11

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/hardware"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
	p11 "github.com/miekg/pkcs11"
)

// Compile-time interface check.
var _ pivcert.PIVCertificateStorage = (*PKCS11CertStorage)(nil)

// pivSlotToCKAIDMap maps PIV slot identifiers to their CKA_ID byte values.
// This matches the YubiKey PIV PKCS#11 CKA_ID convention used by
// pkg/backend/pkcs11/pkcs11.go createSlotID().
var pivSlotToCKAIDMap = map[pivcert.PIVSlot]byte{
	pivcert.PIVSlotAuthentication:     0x01,
	pivcert.PIVSlotDigitalSignature:   0x02,
	pivcert.PIVSlotKeyManagement:      0x03,
	pivcert.PIVSlotCardAuthentication: 0x04,
	pivcert.PIVSlotAttestation:        0x19,
	pivcert.PIVSlotRetired1:           0x05,
	pivcert.PIVSlotRetired2:           0x06,
	pivcert.PIVSlotRetired3:           0x07,
	pivcert.PIVSlotRetired4:           0x08,
	pivcert.PIVSlotRetired5:           0x09,
	pivcert.PIVSlotRetired6:           0x0a,
	pivcert.PIVSlotRetired7:           0x0b,
	pivcert.PIVSlotRetired8:           0x0c,
	pivcert.PIVSlotRetired9:           0x0d,
	pivcert.PIVSlotRetired10:          0x0e,
	pivcert.PIVSlotRetired11:          0x0f,
	pivcert.PIVSlotRetired12:          0x10,
	pivcert.PIVSlotRetired13:          0x11,
	pivcert.PIVSlotRetired14:          0x12,
	pivcert.PIVSlotRetired15:          0x13,
	pivcert.PIVSlotRetired16:          0x14,
	pivcert.PIVSlotRetired17:          0x15,
	pivcert.PIVSlotRetired18:          0x16,
	pivcert.PIVSlotRetired19:          0x17,
	pivcert.PIVSlotRetired20:          0x18,
}

// ckaIDToPIVSlotMap is the reverse mapping from CKA_ID byte to PIV slot.
var ckaIDToPIVSlotMap map[byte]pivcert.PIVSlot

func init() {
	ckaIDToPIVSlotMap = make(map[byte]pivcert.PIVSlot, len(pivSlotToCKAIDMap))
	for slot, id := range pivSlotToCKAIDMap {
		ckaIDToPIVSlotMap[id] = slot
	}
}

// PIVSlotToCKAID returns the CKA_ID byte for a PIV slot.
// Returns the byte and true if found, or 0 and false if the slot
// has no CKA_ID mapping.
func PIVSlotToCKAID(slot pivcert.PIVSlot) (byte, bool) {
	b, ok := pivSlotToCKAIDMap[slot]
	return b, ok
}

// CKAIDToPIVSlot returns the PIV slot for a CKA_ID byte.
// Returns the slot and true if found, or empty string and false
// if the byte has no PIV slot mapping.
func CKAIDToPIVSlot(id byte) (pivcert.PIVSlot, bool) {
	slot, ok := ckaIDToPIVSlotMap[id]
	return slot, ok
}

// moduleRef tracks process-wide use of a PKCS#11 library so that concurrent
// storages created via New share one context, and only the last Close gives
// the library back. PKCS#11 does not reference-count
// C_Initialize/C_Finalize itself, so finalizing while another storage holds
// sessions would invalidate them.
type moduleRef struct {
	ctx  *p11.Ctx
	refs int
	// hold is this package's one hold on the library among all its users in
	// the program: the last of them finalizes it.
	hold *pkcs11module.Hold
}

var (
	modulesMu sync.Mutex
	modules   = make(map[string]*moduleRef)
)

// acquireModule loads and initializes the PKCS#11 library at libPath,
// reusing the existing process-wide context when one is already attached.
func acquireModule(libPath string) (*moduleRef, error) {
	modulesMu.Lock()
	defer modulesMu.Unlock()

	if ref, ok := modules[libPath]; ok {
		ref.refs++
		return ref, nil
	}

	ctx := p11.New(libPath)
	if ctx == nil {
		return nil, pivcert.NewStorageTypeError("New", pivcert.StorageTypePKCS11,
			&errs.Message{Msg: fmt.Sprintf("pkcs11: failed to load library: %s", libPath)})
	}

	// The certificate storage calls the context itself, so its calls cannot be
	// kept apart from those of other users in a module that wants them one at a
	// time.
	hold, err := pkcs11module.AcquireOwned(libPath, func() (bool, error) {
		err := ctx.Initialize()
		if isPKCS11Error(err, p11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
			return false, nil
		}
		return err == nil, err
	}, pkcs11module.Finalizer[p11.Error](ctx.Finalize))
	if err != nil {
		ctx.Destroy()
		return nil, pivcert.NewStorageTypeError("New", pivcert.StorageTypePKCS11,
			&errs.Wrapped{Msg: "pkcs11: Initialize", Err: err})
	}

	ref := &moduleRef{ctx: ctx, refs: 1, hold: hold}
	modules[libPath] = ref
	return ref, nil
}

// releaseModule drops one reference to the library at libPath. The last one
// gives the library back, which finalizes it if no other part of the program
// uses it, and unloads this package's context.
func releaseModule(libPath string) error {
	modulesMu.Lock()
	defer modulesMu.Unlock()

	ref, ok := modules[libPath]
	if !ok {
		return nil
	}
	ref.refs--
	if ref.refs > 0 {
		return nil
	}
	delete(modules, libPath)

	var err error
	if ferr := ref.hold.Release(); ferr != nil {
		err = pivcert.NewStorageTypeError("Close", pivcert.StorageTypePKCS11,
			&errs.Wrapped{Msg: "pkcs11: Finalize", Err: ferr})
	}
	ref.ctx.Destroy()
	return err
}

// PKCS11CertStorage implements PIVCertificateStorage by delegating to
// hardware.PKCS11CertStorage with PIV slot-to-CKA_ID byte mapping.
//
// When created via New, the storage holds a reference on the process-wide
// module registry and releases it in Close, after closing the session pool;
// the program's last user of the library finalizes it. When created via NewFromPool,
// NewFromSession, or NewFromSessionWithSO, the caller retains ownership of
// the context/session and Close releases only the storage itself.
type PKCS11CertStorage struct {
	hw hardware.HardwareCertStorage
	// pool is non-nil only when New created it; Close drains it.
	pool *standalonePool
	// libPath is non-empty only when New acquired a module reference;
	// Close releases it via releaseModule.
	libPath string
	// closed is atomic because PIVCertificateStorage implementations must be
	// safe for concurrent use: every operation reads it while Close writes it.
	closed atomic.Bool
}

// New creates a new PKCS#11-backed PIV certificate storage.
// It initializes the PKCS#11 library, resolves the token slot, creates a
// session pool, and delegates cert operations to hardware.PKCS11CertStorage.
// It refuses a library that a part of the program initialized which does not
// share it with the other users.
func New(config *pivcert.PKCS11StorageConfig) (*PKCS11CertStorage, error) {
	if config == nil {
		return nil, pivcert.NewStorageTypeError("New", pivcert.StorageTypePKCS11, pivcert.ErrInvalidConfig)
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}

	ref, err := acquireModule(config.LibraryPath)
	if err != nil {
		return nil, err
	}
	ctx := ref.ctx

	// teardown releases this call's module reference on error paths.
	teardown := func() {
		if rerr := releaseModule(config.LibraryPath); rerr != nil {
			slog.Warn("pivcert: pkcs11 module release failed", "error", rerr)
		}
	}

	slotID, err := resolveSlot(ctx, config)
	if err != nil {
		teardown()
		return nil, err
	}

	// Create a session pool with a small size (cert ops are infrequent)
	pool, err := newSessionPool(ctx, slotID, config.PIN, 2)
	if err != nil {
		teardown()
		return nil, pivcert.NewStorageTypeError("New", pivcert.StorageTypePKCS11,
			&errs.Wrapped{Msg: "pkcs11: session pool", Err: err})
	}

	var hw hardware.HardwareCertStorage
	if config.RequireSO {
		// hardware.NewPKCS11CertStorageWithSO retains soPIN/userPIN as plain
		// Go strings for the life of the storage (each WithSOSession call
		// re-logs in with them) -- an existing plain-string boundary in
		// pkg/storage/hardware outside this conversion's scope. Opening the
		// secrets here for the single handoff is the unavoidable copy at
		// that boundary.
		soPIN, pinErr := pinPlaintext(config.SOPIN)
		if pinErr != nil {
			if closeErr := pool.Close(); closeErr != nil {
				slog.Warn("pivcert: pkcs11 session pool close failed", "error", closeErr)
			}
			teardown()
			return nil, pivcert.NewStorageTypeError("New", pivcert.StorageTypePKCS11,
				&errs.Wrapped{Msg: "pkcs11: open SO PIN", Err: pinErr})
		}
		userPIN, pinErr := pinPlaintext(config.PIN)
		if pinErr != nil {
			if closeErr := pool.Close(); closeErr != nil {
				slog.Warn("pivcert: pkcs11 session pool close failed", "error", closeErr)
			}
			teardown()
			return nil, pivcert.NewStorageTypeError("New", pivcert.StorageTypePKCS11,
				&errs.Wrapped{Msg: "pkcs11: open PIN", Err: pinErr})
		}
		hw, err = hardware.NewPKCS11CertStorageWithSO(pool, config.TokenLabel, soPIN, userPIN, true)
	} else {
		hw, err = hardware.NewPKCS11CertStorageWithSO(pool, config.TokenLabel, "", "", false)
	}
	if err != nil {
		if closeErr := pool.Close(); closeErr != nil {
			slog.Warn("pivcert: pkcs11 session pool close failed", "error", closeErr)
		}
		teardown()
		return nil, pivcert.NewStorageTypeError("New", pivcert.StorageTypePKCS11, err)
	}

	return &PKCS11CertStorage{hw: hw, pool: pool, libPath: config.LibraryPath}, nil
}

// pinPlaintext opens sec and returns a copy of its plaintext as a Go string
// for hardware.NewPKCS11CertStorageWithSO, which -- like the PKCS#11 library
// underneath it -- only accepts a string. A nil sec (no PIN configured)
// returns "". The caller must not retain the returned string beyond the
// handoff to that call.
func pinPlaintext(sec *secure.Secret) (string, error) {
	if sec == nil {
		return "", nil
	}
	buf, err := sec.Open(context.Background())
	if err != nil {
		return "", err
	}
	defer buf.Destroy()
	var pin string
	if err := buf.WithBytes(func(b []byte) error {
		pin = string(b)
		return nil
	}); err != nil {
		return "", err
	}
	return pin, nil
}

// NewFromPool creates a PKCS#11 PIV certificate storage that reuses an existing
// session pool. This avoids double-initialization when the PKCS#11 library is
// already managed by the backend or module manager.
func NewFromPool(pool hardware.PKCS11SessionProvider, tokenLabel string) (*PKCS11CertStorage, error) {
	if pool == nil {
		return nil, pivcert.NewStorageTypeError("NewFromPool", pivcert.StorageTypePKCS11, pivcert.ErrInvalidConfig)
	}
	hw, err := hardware.NewPKCS11CertStorageWithSO(pool, tokenLabel, "", "", false)
	if err != nil {
		return nil, pivcert.NewStorageTypeError("NewFromPool", pivcert.StorageTypePKCS11, err)
	}
	return &PKCS11CertStorage{hw: hw}, nil
}

// NewFromSession creates a PKCS#11 PIV certificate storage that reuses an
// existing PKCS#11 context and session. This is a convenience wrapper that
// creates a minimal session provider from the raw handles.
func NewFromSession(ctx *p11.Ctx, session p11.SessionHandle, slotID uint) (*PKCS11CertStorage, error) {
	if ctx == nil {
		return nil, pivcert.NewStorageTypeError("NewFromSession", pivcert.StorageTypePKCS11, pivcert.ErrInvalidConfig)
	}
	provider := &singleSessionProvider{ctx: ctx, session: session, slotID: slotID}
	hw, err := hardware.NewPKCS11CertStorageWithSO(provider, "", "", "", false)
	if err != nil {
		return nil, pivcert.NewStorageTypeError("NewFromSession", pivcert.StorageTypePKCS11, err)
	}
	return &PKCS11CertStorage{hw: hw}, nil
}

// NewFromSessionWithSO creates a PKCS#11 PIV certificate storage that reuses
// an existing context and session, with SO (Security Officer) session elevation
// for write/delete operations. Required for YubiKey PIV tokens where
// C_CreateObject and C_DestroyObject are rejected under CKU_USER.
func NewFromSessionWithSO(ctx *p11.Ctx, session p11.SessionHandle, slotID uint, soPin, userPin string) (*PKCS11CertStorage, error) {
	if ctx == nil {
		return nil, pivcert.NewStorageTypeError("NewFromSessionWithSO", pivcert.StorageTypePKCS11, pivcert.ErrInvalidConfig)
	}
	provider := &singleSessionProvider{
		ctx:     ctx,
		session: session,
		slotID:  slotID,
		soPin:   soPin,
		userPin: userPin,
	}
	hw, err := hardware.NewPKCS11CertStorageWithSO(provider, "", soPin, userPin, true)
	if err != nil {
		return nil, pivcert.NewStorageTypeError("NewFromSessionWithSO", pivcert.StorageTypePKCS11, err)
	}
	return &PKCS11CertStorage{hw: hw}, nil
}

// pivID converts a PIV slot to the string ID used by HardwareCertStorage.
// The CKA_ID byte value is stored as a single-byte string so that
// hardware.PKCS11CertStorage sets CKA_ID to the exact PIV byte.
func pivID(slot pivcert.PIVSlot) (string, error) {
	b, ok := pivSlotToCKAIDMap[slot]
	if !ok {
		return "", pivcert.ErrInvalidSlot
	}
	return string([]byte{b}), nil
}

// Store stores a certificate for the given PIV slot on the PKCS#11 token.
func (s *PKCS11CertStorage) Store(slot pivcert.PIVSlot, cert *x509.Certificate) error {
	if s.closed.Load() {
		return pivcert.NewStorageError("Store", slot, pivcert.ErrStorageClosed)
	}
	if !slot.IsValid() {
		return pivcert.NewStorageError("Store", slot, pivcert.ErrInvalidSlot)
	}
	if cert == nil {
		return pivcert.NewStorageError("Store", slot, pivcert.ErrInvalidCertificate)
	}
	if len(cert.Raw) > pivcert.MaxCertSizePKCS11 {
		return pivcert.NewStorageError("Store", slot, pivcert.ErrCertificateTooLarge)
	}

	id, err := pivID(slot)
	if err != nil {
		return pivcert.NewStorageError("Store", slot, err)
	}
	if err := s.hw.SaveCert(id, cert); err != nil {
		return pivcert.NewStorageError("Store", slot, err)
	}
	return nil
}

// Retrieve retrieves the certificate for the given PIV slot from the token.
func (s *PKCS11CertStorage) Retrieve(slot pivcert.PIVSlot) (*x509.Certificate, error) {
	if s.closed.Load() {
		return nil, pivcert.NewStorageError("Retrieve", slot, pivcert.ErrStorageClosed)
	}
	if !slot.IsValid() {
		return nil, pivcert.NewStorageError("Retrieve", slot, pivcert.ErrInvalidSlot)
	}

	id, err := pivID(slot)
	if err != nil {
		return nil, pivcert.NewStorageError("Retrieve", slot, err)
	}
	cert, err := s.hw.GetCert(id)
	if err != nil {
		return nil, pivcert.NewStorageError("Retrieve", slot, pivcert.ErrCertificateNotFound)
	}
	return cert, nil
}

// Delete removes the certificate from the given PIV slot on the token.
func (s *PKCS11CertStorage) Delete(slot pivcert.PIVSlot) error {
	if s.closed.Load() {
		return pivcert.NewStorageError("Delete", slot, pivcert.ErrStorageClosed)
	}
	if !slot.IsValid() {
		return pivcert.NewStorageError("Delete", slot, pivcert.ErrInvalidSlot)
	}

	id, err := pivID(slot)
	if err != nil {
		return pivcert.NewStorageError("Delete", slot, err)
	}
	if err := s.hw.DeleteCert(id); err != nil {
		// Translate the hardware-layer not-found sentinel into the pivcert API
		// sentinel callers assert on; surface all other errors (e.g. a token
		// that does not support deletion) unchanged.
		if errors.Is(err, storage.ErrNotFound) {
			return pivcert.NewStorageError("Delete", slot, pivcert.ErrCertificateNotFound)
		}
		return pivcert.NewStorageError("Delete", slot, err)
	}
	return nil
}

// List returns information about all certificate objects stored on the token.
// Only objects whose CKA_ID maps to a known PIV slot are included.
func (s *PKCS11CertStorage) List() ([]pivcert.PIVSlotInfo, error) {
	if s.closed.Load() {
		return nil, pivcert.NewStorageTypeError("List", pivcert.StorageTypePKCS11, pivcert.ErrStorageClosed)
	}

	ids, err := s.hw.ListCerts()
	if err != nil {
		return nil, pivcert.NewStorageTypeError("List", pivcert.StorageTypePKCS11, err)
	}

	var result []pivcert.PIVSlotInfo
	for _, id := range ids {
		// Map CKA_ID byte back to PIV slot
		if len(id) != 1 {
			continue
		}
		slot, ok := ckaIDToPIVSlotMap[id[0]]
		if !ok {
			continue
		}

		cert, err := s.hw.GetCert(id)
		if err != nil {
			continue
		}

		result = append(result, pivcert.NewSlotInfo(slot, cert, time.Now().UTC()))
	}
	return result, nil
}

// Import imports a certificate from external encoding into the given PIV slot.
func (s *PKCS11CertStorage) Import(slot pivcert.PIVSlot, data []byte, format pivcert.CertFormat) error {
	if len(data) == 0 {
		return pivcert.NewStorageError("Import", slot, pivcert.ErrInvalidCertificate)
	}

	cert, err := parseCertificate(slot, data, format)
	if err != nil {
		return err
	}
	return s.Store(slot, cert)
}

// Export exports a certificate from the given PIV slot in the specified format.
func (s *PKCS11CertStorage) Export(slot pivcert.PIVSlot, format pivcert.CertFormat) ([]byte, error) {
	cert, err := s.Retrieve(slot)
	if err != nil {
		return nil, err
	}

	switch format {
	case pivcert.FormatDER:
		return cert.Raw, nil
	case pivcert.FormatPEM:
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), nil
	default:
		return nil, pivcert.NewStorageError("Export", slot, pivcert.ErrInvalidFormat)
	}
}

// Close releases resources. After Close, all methods return ErrStorageClosed.
// When the storage was created via New, Close also drains the session pool
// and releases its module reference (finalizing the PKCS#11 library when the
// last reference is released); storages created from an external pool or
// session leave the caller-owned context untouched.
func (s *PKCS11CertStorage) Close() error {
	// CompareAndSwap so two concurrent Close calls cannot both proceed to tear
	// down the pool and release the module reference.
	if !s.closed.CompareAndSwap(false, true) {
		return pivcert.NewStorageTypeError("Close", pivcert.StorageTypePKCS11, pivcert.ErrStorageClosed)
	}

	err := s.hw.Close()
	if s.pool != nil {
		err = errors.Join(err, s.pool.Close())
	}
	if s.libPath != "" {
		if rerr := releaseModule(s.libPath); rerr != nil && err == nil {
			err = rerr
		}
	}
	return err
}

// Type returns the storage type identifier.
func (s *PKCS11CertStorage) Type() pivcert.PIVStorageType {
	return pivcert.StorageTypePKCS11
}

// --- helpers ---

// singleSessionProvider wraps a raw ctx+session for backward compatibility
// with NewFromSession. It does NOT pool sessions — each WithSession call
// reuses the same session handle. When soPin is set, it also implements
// PKCS11SOSessionProvider for YubiKey PIV SO login elevation.
type singleSessionProvider struct {
	ctx     *p11.Ctx
	session p11.SessionHandle
	slotID  uint
	soPin   string
	userPin string
}

func (p *singleSessionProvider) WithSession(fn func(p11.SessionHandle) error) error {
	return fn(p.session)
}
func (p *singleSessionProvider) Ctx() *p11.Ctx { return p.ctx }
func (p *singleSessionProvider) SlotID() uint  { return p.slotID }

// WithSOSession switches the session login from CKU_USER to CKU_SO,
// executes fn, then restores CKU_USER login.
func (p *singleSessionProvider) WithSOSession(soPin, userPin string, fn func(p11.SessionHandle) error) error {
	// The pre-SO-login logout's own failure has no bearing on whether the SO
	// login that follows succeeds -- CKU_USER and CKU_SO are mutually
	// exclusive token login states, so Login below will itself report
	// CKR_USER_ALREADY_LOGGED_IN or succeed regardless -- but it is still
	// surfaced, joined onto whatever this call goes on to return, rather than
	// discarded.
	logoutErr := p.ctx.Logout(p.session)
	if err := p.ctx.Login(p.session, p11.CKU_SO, soPin); err != nil {
		if !isPKCS11Error(err, p11.CKR_USER_ALREADY_LOGGED_IN) {
			restoreErr := p.ctx.Login(p.session, p11.CKU_USER, userPin)
			return errors.Join(&errs.Wrapped{Msg: "pkcs11: SO login", Err: err}, restoreErr, logoutErr)
		}
	}

	fnErr := fn(p.session)

	logoutErr = p.ctx.Logout(p.session)
	if userPin != "" {
		if err := p.ctx.Login(p.session, p11.CKU_USER, userPin); err != nil {
			if !isPKCS11Error(err, p11.CKR_USER_ALREADY_LOGGED_IN) {
				return errors.Join(&errs.Affix{Prefix: "pkcs11: user login restore: ", Err: err, Suffix: fmt.Sprintf(" (original: %v)", fnErr)}, logoutErr)
			}
		}
	}
	return errors.Join(fnErr, logoutErr)
}

// newSessionPool creates a minimal session pool for standalone use.
// It satisfies hardware.PKCS11SessionProvider.
type standalonePool struct {
	ctx    *p11.Ctx
	slotID uint
	ch     chan p11.SessionHandle
}

func newSessionPool(ctx *p11.Ctx, slotID uint, pin *secure.Secret, size int) (*standalonePool, error) {
	pool := &standalonePool{
		ctx:    ctx,
		slotID: slotID,
		ch:     make(chan p11.SessionHandle, size),
	}
	for i := 0; i < size; i++ {
		sess, err := ctx.OpenSession(slotID, p11.CKF_SERIAL_SESSION|p11.CKF_RW_SESSION)
		if err != nil {
			return nil, errors.Join(err, pool.Close())
		}
		pool.ch <- sess
	}
	if pin != nil {
		buf, err := pin.Open(context.Background())
		if err != nil {
			return nil, errors.Join(err, pool.Close())
		}
		sess := <-pool.ch
		// miekg/pkcs11's Login takes a Go string, so this converts the
		// opened buffer into an unwipeable copy for the duration of the
		// call -- an unavoidable copy at that library boundary.
		loginErr := buf.WithBytes(func(b []byte) error {
			return ctx.Login(sess, p11.CKU_USER, string(b))
		})
		buf.Destroy()
		pool.ch <- sess
		if loginErr != nil && !isPKCS11Error(loginErr, p11.CKR_USER_ALREADY_LOGGED_IN) {
			return nil, errors.Join(loginErr, pool.Close())
		}
	}
	return pool, nil
}

func (p *standalonePool) WithSession(fn func(p11.SessionHandle) error) error {
	sess := <-p.ch
	err := fn(sess)
	p.ch <- sess
	return err
}
func (p *standalonePool) Ctx() *p11.Ctx { return p.ctx }
func (p *standalonePool) SlotID() uint  { return p.slotID }

// WithSOSession switches the session login from CKU_USER to CKU_SO,
// executes fn, then restores CKU_USER login.
func (p *standalonePool) WithSOSession(soPin, userPin string, fn func(p11.SessionHandle) error) error {
	sess := <-p.ch
	defer func() { p.ch <- sess }()

	// See singleSessionProvider.WithSOSession for why the pre-SO-login
	// logout's error is joined rather than discarded even though it cannot
	// change the Login call that follows.
	logoutErr := p.ctx.Logout(sess)
	if err := p.ctx.Login(sess, p11.CKU_SO, soPin); err != nil {
		if !isPKCS11Error(err, p11.CKR_USER_ALREADY_LOGGED_IN) {
			restoreErr := p.ctx.Login(sess, p11.CKU_USER, userPin)
			return errors.Join(&errs.Wrapped{Msg: "pkcs11: SO login", Err: err}, restoreErr, logoutErr)
		}
	}

	fnErr := fn(sess)

	logoutErr = p.ctx.Logout(sess)
	if userPin != "" {
		if err := p.ctx.Login(sess, p11.CKU_USER, userPin); err != nil {
			if !isPKCS11Error(err, p11.CKR_USER_ALREADY_LOGGED_IN) {
				return errors.Join(&errs.Affix{Prefix: "pkcs11: user login restore: ", Err: err, Suffix: fmt.Sprintf(" (original: %v)", fnErr)}, logoutErr)
			}
		}
	}
	return errors.Join(fnErr, logoutErr)
}

// Close closes every session this pool holds and joins their C_CloseSession
// errors into a single returned error.
func (p *standalonePool) Close() error {
	var err error
	for {
		select {
		case sess := <-p.ch:
			err = errors.Join(err, p.ctx.CloseSession(sess))
		default:
			return err
		}
	}
}

// resolveSlot determines the PKCS#11 slot to use based on the configuration.
func resolveSlot(ctx *p11.Ctx, config *pivcert.PKCS11StorageConfig) (uint, error) {
	if config.SlotID >= 0 {
		return uint(config.SlotID), nil
	}

	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return 0, pivcert.NewStorageTypeError("resolveSlot", pivcert.StorageTypePKCS11,
			&errs.Wrapped{Msg: "pkcs11: GetSlotList", Err: err})
	}
	if len(slots) == 0 {
		return 0, pivcert.NewStorageTypeError("resolveSlot", pivcert.StorageTypePKCS11, pivcert.ErrTokenNotFound)
	}

	if config.TokenLabel == "" {
		return slots[0], nil
	}

	for _, slot := range slots {
		tokenInfo, err := ctx.GetTokenInfo(slot)
		if err != nil {
			continue
		}
		if strings.TrimRight(tokenInfo.Label, " ") == strings.TrimRight(config.TokenLabel, " ") {
			return slot, nil
		}
	}
	return 0, pivcert.NewStorageTypeError("resolveSlot", pivcert.StorageTypePKCS11, pivcert.ErrTokenNotFound)
}

// parseCertificate parses certificate data from the given format.
func parseCertificate(slot pivcert.PIVSlot, data []byte, format pivcert.CertFormat) (*x509.Certificate, error) {
	switch format {
	case pivcert.FormatDER:
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, pivcert.NewStorageError("Import", slot, pivcert.ErrInvalidCertificate)
		}
		return cert, nil
	case pivcert.FormatPEM:
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, pivcert.NewStorageError("Import", slot, pivcert.ErrInvalidFormat)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, pivcert.NewStorageError("Import", slot, pivcert.ErrInvalidCertificate)
		}
		return cert, nil
	default:
		return nil, pivcert.NewStorageError("Import", slot, pivcert.ErrInvalidFormat)
	}
}

// isPKCS11Error checks if the given error is a specific PKCS#11 return value.
func isPKCS11Error(err error, rv uint) bool {
	if err == nil {
		return false
	}
	p11Err, ok := err.(p11.Error)
	if !ok {
		return false
	}
	return uint(p11Err) == rv
}
