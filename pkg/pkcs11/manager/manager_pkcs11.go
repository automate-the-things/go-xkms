//go:build pkcs11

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

package manager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	pkcs11backend "github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/miekg/pkcs11"
)

// loadedModule holds the runtime state for a single PKCS#11 module.
type loadedModule struct {
	info   ModuleInfo
	p11ctx *pkcs11.Ctx
	// hold is the manager's share of the module, which other parts of the
	// program may have open too.
	hold *pkcs11module.Hold
	// sessions holds the session that the manager opened for the connection to
	// each slot, until it is closed.
	sessions map[uint]pkcs11.SessionHandle
}

// usable returns an error if the module could not be finalized. Its entry is
// then only there to be unregistered again: the manager has no hold on the
// module any more, and another user may finalize it.
func (mod *loadedModule) usable() error {
	if mod.info.State != ModuleStateError {
		return nil
	}
	return &errs.Detail{Err: ErrModuleFinalizeFailed, Detail: mod.info.ErrorMsg}
}

// closeSession closes the session of the connection to the slot, if it is
// still open. One that the module does not know any more is not tried again.
func (mod *loadedModule) closeSession(slotID uint) error {
	session, open := mod.sessions[slotID]
	if !open {
		return nil
	}
	err := mod.p11ctx.CloseSession(session)
	if err == nil {
		delete(mod.sessions, slotID)
		return nil
	}
	if isP11Code(err, pkcs11.CKR_SESSION_HANDLE_INVALID, pkcs11.CKR_SESSION_CLOSED,
		pkcs11.CKR_DEVICE_REMOVED, pkcs11.CKR_CRYPTOKI_NOT_INITIALIZED) {
		delete(mod.sessions, slotID)
	}
	return &errs.Detail{Err: ErrSessionCloseFailed, Detail: err.Error()}
}

// memoryManager is the production implementation of Manager.
type memoryManager struct {
	mu          sync.RWMutex
	modules     map[string]*loadedModule
	connections map[string]*Connection // key: moduleID:slotID
	closed      bool
	log         *slog.Logger
}

// Compile-time interface check.
var _ Manager = (*memoryManager)(nil)

// New creates a new PKCS#11 module manager.
func New(opts ...Option) Manager {
	o := &options{}
	for _, opt := range opts {
		opt(o)
	}

	logger := o.logger
	if logger == nil {
		logger = slog.Default()
	}

	return &memoryManager{
		modules:     make(map[string]*loadedModule),
		connections: make(map[string]*Connection),
		log:         logger,
	}
}

// IsAvailable returns true because PKCS#11 support is compiled in.
func (m *memoryManager) IsAvailable() bool {
	return true
}

// RegisterModule loads a PKCS#11 library, initializes it unless another part of
// the program has, and enumerates its slots.
func (m *memoryManager) RegisterModule(libraryPath, displayName string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return "", ErrManagerClosed
	}

	if err := validateLibraryPath(libraryPath); err != nil {
		return "", err
	}

	moduleID := DeriveModuleID(libraryPath)

	if _, exists := m.modules[moduleID]; exists {
		return "", ErrModuleAlreadyLoaded
	}

	p11ctx := pkcs11.New(libraryPath)
	if p11ctx == nil {
		return "", ErrModuleLoadFailed
	}

	hold, err := pkcs11module.Acquire(libraryPath, func() (bool, error) {
		err := p11ctx.Initialize()
		if errors.Is(err, pkcs11.Error(pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
			return false, nil
		}
		return err == nil, err
	}, pkcs11module.Finalizer[pkcs11.Error](p11ctx.Finalize))
	if err != nil {
		p11ctx.Destroy()
		return "", ErrModuleInitFailed
	}

	slots, err := m.enumerateSlots(p11ctx, hold)
	if err != nil {
		releaseErr := hold.Release()
		p11ctx.Destroy()
		return "", errors.Join(err, releaseErr)
	}

	mod := &loadedModule{
		info: ModuleInfo{
			ID:          moduleID,
			DisplayName: displayName,
			LibraryPath: libraryPath,
			State:       ModuleStateLoaded,
			Slots:       slots,
		},
		p11ctx:   p11ctx,
		hold:     hold,
		sessions: make(map[uint]pkcs11.SessionHandle),
	}

	m.modules[moduleID] = mod

	m.log.Info("pkcs11 manager: module registered",
		"module_id", moduleID,
		"library", libraryPath,
		"slots", len(slots))

	return moduleID, nil
}

// UnregisterModule unloads a PKCS#11 module, and finalizes it if no other part
// of the program uses it. A connection that does not close properly does not
// keep the module, and its error is returned. A module that could not be
// finalized stays listed with its error. Nothing but another UnregisterModule,
// which tries again, can be done with it.
func (m *memoryManager) UnregisterModule(moduleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrManagerClosed
	}

	mod, exists := m.modules[moduleID]
	if !exists {
		return ErrModuleNotFound
	}

	// Close all connections for this module first
	var closeErr error
	for connID, conn := range m.connections {
		if conn.ModuleID == moduleID {
			if err := m.disconnectLocked(conn); err != nil {
				m.log.Warn("pkcs11 manager: failed to disconnect during unregister",
					"connection_id", connID,
					"error", err)
				closeErr = errors.Join(closeErr, err)
			}
			delete(m.connections, connID)
		}
	}

	if err := mod.hold.Release(); err != nil {
		mod.info.State = ModuleStateError
		mod.info.ErrorMsg = err.Error()
		return errors.Join(mod.usable(), closeErr)
	}

	mod.p11ctx.Destroy()
	delete(m.modules, moduleID)

	m.log.Info("pkcs11 manager: module unregistered", "module_id", moduleID)

	return closeErr
}

// RefreshSlots re-enumerates slots for a loaded module.
func (m *memoryManager) RefreshSlots(moduleID string) ([]SlotInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	mod, exists := m.modules[moduleID]
	if !exists {
		return nil, ErrModuleNotFound
	}

	if err := mod.usable(); err != nil {
		return nil, err
	}

	slots, err := m.enumerateSlots(mod.p11ctx, mod.hold)
	if err != nil {
		return nil, err
	}

	mod.info.Slots = slots

	m.log.Info("pkcs11 manager: slots refreshed",
		"module_id", moduleID,
		"slots", len(slots))

	return slots, nil
}

// GetModule returns info about a registered module.
func (m *memoryManager) GetModule(moduleID string) (*ModuleInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	mod, exists := m.modules[moduleID]
	if !exists {
		return nil, ErrModuleNotFound
	}

	// Return a copy to prevent external mutation.
	info := mod.info
	info.Slots = make([]SlotInfo, len(mod.info.Slots))
	copy(info.Slots, mod.info.Slots)

	return &info, nil
}

// ListModules returns all registered modules sorted by ID.
func (m *memoryManager) ListModules() []ModuleInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]ModuleInfo, 0, len(m.modules))
	for _, mod := range m.modules {
		info := mod.info
		info.Slots = make([]SlotInfo, len(mod.info.Slots))
		copy(info.Slots, mod.info.Slots)
		result = append(result, info)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})

	return result
}

// ListTokens returns all detected tokens across all modules.
func (m *memoryManager) ListTokens() []TokenInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var tokens []TokenInfo

	for _, mod := range m.modules {
		for _, slot := range mod.info.Slots {
			if !slot.TokenPresent {
				continue
			}

			connID := connectionID(mod.info.ID, slot.SlotID)
			_, connected := m.connections[connID]

			tokens = append(tokens, TokenInfo{
				ModuleID:     mod.info.ID,
				ModuleName:   mod.info.DisplayName,
				SlotID:       slot.SlotID,
				Label:        slot.Label,
				Manufacturer: slot.Manufacturer,
				Model:        slot.Model,
				Serial:       slot.Serial,
				Initialized:  slot.Initialized,
				Connected:    connected,
			})
		}
	}

	return tokens
}

// InitializeToken initializes a new token with SO PIN and User PIN.
//
// It needs the module alone, from the first call to the last: C_InitToken fails
// while the token has a session, and the login that follows holds for every
// session of the program. It therefore refuses while the manager has a
// connection in the module or another part of the program uses it. A part that
// comes meanwhile waits for the end.
func (m *memoryManager) InitializeToken(moduleID string, slotID uint, label, soPin, userPin string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrManagerClosed
	}

	mod, exists := m.modules[moduleID]
	if !exists {
		return ErrModuleNotFound
	}
	if err := mod.usable(); err != nil {
		return err
	}

	// Validate slot exists
	var slotInfo *SlotInfo
	for i := range mod.info.Slots {
		if mod.info.Slots[i].SlotID == slotID {
			slotInfo = &mod.info.Slots[i]
			break
		}
	}
	if slotInfo == nil {
		return ErrSlotNotFound
	}
	if !slotInfo.TokenPresent {
		return ErrTokenNotPresent
	}

	// Validate PINs
	if len(soPin) < 4 || len(soPin) > 32 {
		return ErrInvalidPIN
	}
	if len(userPin) < 4 || len(userPin) > 32 {
		return ErrInvalidPIN
	}

	for _, conn := range m.connections {
		if conn.ModuleID == moduleID {
			return &errs.Detail{Err: ErrTokenInitFailed, Detail: fmt.Sprintf("the module has a connection to slot %d", conn.SlotID)}
		}
	}
	err := mod.hold.Alone(func() error { return m.setUpToken(mod, slotID, label, soPin, userPin) })
	if errors.Is(err, pkcs11module.ErrInUse) {
		return &errs.Detail{Err: ErrTokenInitFailed, Detail: err.Error()}
	}
	if err != nil {
		return err
	}

	m.log.Info("pkcs11 manager: token initialized",
		"module_id", moduleID,
		"slot_id", slotID,
		"label", label)

	return nil
}

// setUpToken initializes the token and its user PIN, and lists the slots again.
// The caller holds the lock and has the module alone.
func (m *memoryManager) setUpToken(mod *loadedModule, slotID uint, label, soPin, userPin string) (err error) {
	// Initialize the token
	if err := mod.p11ctx.InitToken(slotID, soPin, label); err != nil {
		return &errs.Detail{Err: ErrTokenInitFailed, Detail: fmt.Sprintf("%v", err)}
	}

	// Open a session as SO to initialize the user PIN
	session, err := mod.p11ctx.OpenSession(slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return &errs.Detail{Err: ErrSessionOpenFailed, Detail: fmt.Sprintf("%v", err)}
	}
	defer func() {
		if closeErr := mod.p11ctx.CloseSession(session); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// Login as SO
	if err := mod.p11ctx.Login(session, pkcs11.CKU_SO, soPin); err != nil {
		return &errs.Detail{Err: ErrLoginFailed, Detail: fmt.Sprintf("%v", err)}
	}
	defer func() {
		if logoutErr := mod.p11ctx.Logout(session); logoutErr != nil {
			err = errors.Join(err, logoutErr)
		}
	}()

	// Initialize user PIN
	if err := mod.p11ctx.InitPIN(session, userPin); err != nil {
		return &errs.Detail{Err: ErrPINInitFailed, Detail: fmt.Sprintf("%v", err)}
	}

	// Refresh slots to update token info
	slots, err := m.enumerateSlots(mod.p11ctx, mod.hold)
	if err == nil {
		mod.info.Slots = slots
	}

	return nil
}

// TestLogin verifies that login to a token works without creating a full backend.
// This is useful for connection testing in UI flows where we just need to verify
// the PIN is correct without setting up the full backend infrastructure.
//
// A token checks a PIN only while nobody is logged in. TestLogin returns an
// error for a token that somebody is logged in to, and leaves that login alone.
func (m *memoryManager) TestLogin(moduleID string, slotID uint, userPin string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrManagerClosed
	}

	mod, exists := m.modules[moduleID]
	if !exists {
		return ErrModuleNotFound
	}
	if err := mod.usable(); err != nil {
		return err
	}

	// Find slot info
	var slotInfo *SlotInfo
	for i := range mod.info.Slots {
		if mod.info.Slots[i].SlotID == slotID {
			slotInfo = &mod.info.Slots[i]
			break
		}
	}
	if slotInfo == nil {
		return ErrSlotNotFound
	}
	if !slotInfo.TokenPresent {
		return ErrTokenNotPresent
	}
	if !slotInfo.Initialized {
		return ErrTokenNotInitialized
	}

	// In a foreign module the whole test is one call, so that no other user of
	// the program meets its login.
	if err := pkcs11module.Call(mod.hold, func() error { return tryLogin(mod.p11ctx, slotID, userPin) }); err != nil {
		return err
	}

	m.log.Info("pkcs11 manager: login test successful",
		"module_id", moduleID,
		"slot_id", slotID,
		"token_label", slotInfo.Label)

	return nil
}

// tryLogin opens a session, logs in with the PIN unless it is empty, and logs
// out again.
func tryLogin(ctx *pkcs11.Ctx, slotID uint, userPin string) (err error) {
	session, err := ctx.OpenSession(slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return &errs.Detail{Err: ErrSessionOpenFailed, Detail: fmt.Sprintf("%v", err)}
	}
	defer func() {
		if closeErr := ctx.CloseSession(session); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	if userPin == "" {
		return nil
	}
	loginErr := ctx.Login(session, pkcs11.CKU_USER, userPin)
	if isAlreadyLoggedIn(loginErr) {
		return &errs.Detail{Err: ErrLoginFailed, Detail: fmt.Sprintf("the token did not check the PIN, because a user is logged in already: %v", loginErr)}
	}
	if loginErr != nil {
		return &errs.Detail{Err: ErrLoginFailed, Detail: fmt.Sprintf("%v", loginErr)}
	}
	if logoutErr := ctx.Logout(session); logoutErr != nil {
		return &errs.Detail{Err: ErrLogoutFailed, Detail: fmt.Sprintf("%v", logoutErr)}
	}
	return nil
}

// Connect opens a session to a token and creates a Backend.
//
// It refuses a module that a part of the program initialized which does not
// share it. The calls in such a module have to come one at a time, and the
// connection hands out the module's context, whose calls nobody orders.
func (m *memoryManager) Connect(moduleID string, slotID uint, userPin, soPin string) (Backend, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	connID := connectionID(moduleID, slotID)
	if _, exists := m.connections[connID]; exists {
		return nil, ErrConnectionAlreadyExists
	}

	mod, exists := m.modules[moduleID]
	if !exists {
		return nil, ErrModuleNotFound
	}
	if err := mod.usable(); err != nil {
		return nil, err
	}
	if mod.hold.Foreign() {
		return nil, &errs.Detail{Err: ErrSessionOpenFailed, Detail: pkcs11module.ErrForeign.Error()}
	}

	// Find slot info
	var slotInfo *SlotInfo
	for i := range mod.info.Slots {
		if mod.info.Slots[i].SlotID == slotID {
			slotInfo = &mod.info.Slots[i]
			break
		}
	}
	if slotInfo == nil {
		return nil, ErrSlotNotFound
	}
	if !slotInfo.TokenPresent {
		return nil, ErrTokenNotPresent
	}
	if !slotInfo.Initialized {
		return nil, ErrTokenNotInitialized
	}

	// Open session
	session, err := mod.p11ctx.OpenSession(slotID, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, &errs.Detail{Err: ErrSessionOpenFailed, Detail: fmt.Sprintf("%v", err)}
	}

	// Login as user
	if userPin != "" {
		if loginErr := mod.p11ctx.Login(session, pkcs11.CKU_USER, userPin); loginErr != nil {
			if !isAlreadyLoggedIn(loginErr) {
				closeErr := mod.p11ctx.CloseSession(session)
				return nil, errors.Join(&errs.Detail{Err: ErrLoginFailed, Detail: fmt.Sprintf("%v", loginErr)}, closeErr)
			}
		}
	}

	// Create memory storage for key and cert metadata
	keyStorage, err := storage.NewMemoryBackend()
	if err != nil {
		closeErr := mod.p11ctx.CloseSession(session)
		return nil, errors.Join(&errs.Wrapped{Msg: "failed to create key storage", Err: err}, closeErr)
	}
	certStorage, err := storage.NewMemoryBackend()
	if err != nil {
		closeErr := mod.p11ctx.CloseSession(session)
		return nil, errors.Join(&errs.Wrapped{Msg: "failed to create cert storage", Err: err}, closeErr)
	}

	// Create PKCS#11 backend
	pinSecret, err := types.NewLiteralSecretValue(context.Background(), []byte(userPin))
	if err != nil {
		return nil, errors.Join(err, mod.p11ctx.CloseSession(session))
	}
	soPINSecret, err := types.NewLiteralSecretValue(context.Background(), []byte(soPin))
	if err != nil {
		return nil, errors.Join(err, mod.p11ctx.CloseSession(session))
	}
	slotIDPtr := int(slotID)
	config := &pkcs11backend.Config{
		Library:     mod.info.LibraryPath,
		Slot:        &slotIDPtr,
		PIN:         pinSecret,
		SOPIN:       soPINSecret,
		TokenLabel:  slotInfo.Label,
		KeyStorage:  keyStorage,
		CertStorage: certStorage,
	}

	backend, err := pkcs11backend.NewBackend(config)
	if err != nil {
		closeErr := mod.p11ctx.CloseSession(session)
		return nil, errors.Join(err, closeErr)
	}

	conn := &Connection{
		ModuleID:      moduleID,
		SlotID:        slotID,
		TokenLabel:    slotInfo.Label,
		Backend:       backend,
		SessionHandle: uint(session),
		P11Ctx:        mod.p11ctx,
	}

	m.connections[connID] = conn
	mod.sessions[slotID] = session

	m.log.Info("pkcs11 manager: connected to token",
		"module_id", moduleID,
		"slot_id", slotID,
		"token_label", slotInfo.Label)

	return backend, nil
}

// Disconnect closes the connection to a token.
func (m *memoryManager) Disconnect(moduleID string, slotID uint) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrManagerClosed
	}

	connID := connectionID(moduleID, slotID)
	conn, exists := m.connections[connID]
	if !exists {
		return ErrConnectionNotFound
	}

	if err := m.disconnectLocked(conn); err != nil {
		return err
	}

	delete(m.connections, connID)

	m.log.Info("pkcs11 manager: disconnected from token",
		"module_id", moduleID,
		"slot_id", slotID)

	return nil
}

// disconnectLocked closes a connection: the backend, and the session that the
// manager opened for it. The session is closed even if the backend fails to,
// and both errors are returned (caller must hold lock).
func (m *memoryManager) disconnectLocked(conn *Connection) error {
	var err error
	if conn.Backend != nil {
		err = conn.Backend.Close()
	}
	if mod, exists := m.modules[conn.ModuleID]; exists {
		err = errors.Join(err, mod.closeSession(conn.SlotID))
	}
	return err
}

// GetConnection returns an existing connection if one exists.
func (m *memoryManager) GetConnection(moduleID string, slotID uint) (*Connection, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		return nil, ErrManagerClosed
	}

	connID := connectionID(moduleID, slotID)
	conn, exists := m.connections[connID]
	if !exists {
		return nil, ErrConnectionNotFound
	}

	return conn, nil
}

// ListConnections returns all active connections.
func (m *memoryManager) ListConnections() []*Connection {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]*Connection, 0, len(m.connections))
	for _, conn := range m.connections {
		result = append(result, conn)
	}

	return result
}

// Close gives back all modules, as UnregisterModule does, and releases
// resources. It releases all of them whatever fails, and returns what failed.
func (m *memoryManager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return nil
	}

	m.closed = true

	var closeErr error

	// Close all connections
	for _, conn := range m.connections {
		if err := m.disconnectLocked(conn); err != nil {
			m.log.Warn("pkcs11 manager: failed to disconnect during close",
				"module_id", conn.ModuleID,
				"slot_id", conn.SlotID,
				"error", err)
			closeErr = errors.Join(closeErr, err)
		}
	}
	m.connections = make(map[string]*Connection)

	// Give back all modules
	for id, mod := range m.modules {
		if err := mod.hold.Release(); err != nil {
			m.log.Warn("pkcs11 manager: finalize failed during close",
				"module_id", id,
				"error", err)
			closeErr = errors.Join(closeErr, &errs.Detail{Err: ErrModuleFinalizeFailed, Detail: err.Error()})
		}
		mod.p11ctx.Destroy()
	}
	m.modules = make(map[string]*loadedModule)

	m.log.Info("pkcs11 manager: closed")

	return closeErr
}

// enumerateSlots queries the module for all slots and gathers token info. The
// hold is the manager's on that module.
func (m *memoryManager) enumerateSlots(ctx *pkcs11.Ctx, hold *pkcs11module.Hold) (slots []SlotInfo, err error) {
	err = pkcs11module.Call(hold, func() error {
		slots, err = listSlots(ctx)
		return err
	})
	return slots, err
}

// listSlots makes the calls of enumerateSlots.
func listSlots(ctx *pkcs11.Ctx) ([]SlotInfo, error) {
	slotIDs, err := ctx.GetSlotList(false)
	if err != nil {
		return nil, ErrModuleLoadFailed
	}

	result := make([]SlotInfo, 0, len(slotIDs))

	for _, sid := range slotIDs {
		si := SlotInfo{
			SlotID: sid,
		}

		tokenInfo, tokenErr := ctx.GetTokenInfo(sid)
		if tokenErr != nil {
			// Token not present or not accessible
			si.TokenPresent = false
			result = append(result, si)
			continue
		}

		si.TokenPresent = true
		si.Label = strings.TrimSpace(tokenInfo.Label)
		si.Serial = strings.TrimSpace(tokenInfo.SerialNumber)
		si.Manufacturer = strings.TrimSpace(tokenInfo.ManufacturerID)
		si.Model = strings.TrimSpace(tokenInfo.Model)
		si.Initialized = (tokenInfo.Flags & pkcs11.CKF_TOKEN_INITIALIZED) != 0
		si.HardwareVersion = fmt.Sprintf("%d.%d",
			tokenInfo.HardwareVersion.Major,
			tokenInfo.HardwareVersion.Minor)
		si.FirmwareVersion = fmt.Sprintf("%d.%d",
			tokenInfo.FirmwareVersion.Major,
			tokenInfo.FirmwareVersion.Minor)

		result = append(result, si)
	}

	return result, nil
}

// validateLibraryPath checks that the library path is valid.
func validateLibraryPath(path string) error {
	if path == "" {
		return ErrInvalidLibraryPath
	}
	info, err := os.Stat(path)
	if err != nil {
		return ErrInvalidLibraryPath
	}
	if info.IsDir() {
		return ErrInvalidLibraryPath
	}
	return nil
}

// isAlreadyLoggedIn checks if the error indicates CKR_USER_ALREADY_LOGGED_IN.
func isAlreadyLoggedIn(err error) bool {
	return isP11Code(err, pkcs11.CKR_USER_ALREADY_LOGGED_IN)
}

// isP11Code checks if the error carries one of the PKCS#11 return values.
func isP11Code(err error, codes ...uint) bool {
	var p11err pkcs11.Error
	return isP11Error(err, &p11err) && slices.Contains(codes, uint(p11err))
}

// isP11Error attempts to extract a pkcs11.Error from an error.
func isP11Error(err error, target *pkcs11.Error) bool {
	if p11e, ok := err.(pkcs11.Error); ok {
		*target = p11e
		return true
	}
	return false
}
