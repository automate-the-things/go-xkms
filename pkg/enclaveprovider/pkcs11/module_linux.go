//go:build !android

package pkcs11

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"

	"github.com/jeremyhahn/go-xkms/internal/pkcs11module"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// This file is the only one that imports the loader; a build gate
// (internal/buildgates) holds that.

// module is one user's hold on a PKCS#11 module that is loaded and
// initialized. Its methods are safe for concurrent use.
type module struct {
	lib  *library
	hold *pkcs11module.Hold

	// mu lets calls run side by side and has close wait for them.
	mu     sync.RWMutex
	closed bool
}

// openModule loads the module at the absolute path and initializes it, or
// joins the users it already has in this process.
//
// Loading a module runs its code, so nothing but the caller's path names one:
// no search path and no environment variable.
func openModule(path string) (*module, error) {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return nil, &ModuleError{Path: path, Reason: ErrModulePath}
	}
	lib, err := loadLibrary(path)
	if err != nil {
		return nil, err
	}
	hold, err := pkcs11module.Acquire(path, func() (bool, error) { return lib.initialize(path) }, lib.finalize)
	if err != nil {
		return nil, err
	}
	return &module{lib: lib, hold: hold}, nil
}

// call calls f and returns what it answered. Every argument that is an
// address is one of locked memory (see [withLocked]). After close it answers
// CKR_CRYPTOKI_NOT_INITIALIZED and does not reach the module.
//
// Calls run side by side in a module that was initialized with the operating
// system's locks, as each counted user does. In one that another part of the
// program initialized, the package's calls run one at a time.
func (m *module) call(f function, args ...uintptr) ulong {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ckrCryptokiNotInitialized
	}
	if m.hold.Foreign() {
		m.lib.single.Lock()
		defer m.lib.single.Unlock()
	}
	return m.lib.call(f, args...)
}

// close ends this user's hold once its calls have returned. The module's last
// user in the process finalizes it (see [pkcs11module]). A second close does
// nothing.
func (m *module) close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	return m.hold.Release()
}

// library is a PKCS#11 module mapped into the process.
type library struct {
	functions [functionCount]uintptr

	// single is held through each call of a user whose hold is foreign. The
	// part of the program that initialized the module may have left it to
	// assume that calls come one at a time, and nothing says whether it did.
	single sync.Mutex
}

// libraries holds every module this process has loaded, by the loader's
// handle: one file has one handle, whatever path names it.
//
// A module stays mapped until the process ends, also once it is finalized. It
// may have left destructors for the threads that called it, and those run
// when a thread of the Go runtime ends, which is after any moment this package
// could choose to unmap it.
var libraries = struct {
	sync.Mutex
	byHandle map[uintptr]*library
}{byHandle: map[uintptr]*library{}}

// loadLibrary maps the module at path and reads its function list, or returns
// the one that is mapped already.
func loadLibrary(path string) (*library, error) {
	libraries.Lock()
	defer libraries.Unlock()

	handle, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, &ModuleError{Path: path, Reason: ErrModuleLoad, Err: err}
	}
	if lib, ok := libraries.byHandle[handle]; ok {
		// Give back the reference this Dlopen added.
		if err := purego.Dlclose(handle); err != nil {
			return nil, &ModuleError{Path: path, Reason: ErrModuleLoad, Err: err}
		}
		return lib, nil
	}
	lib, err := readFunctionList(handle)
	if err != nil {
		return nil, &ModuleError{
			Path:   path,
			Reason: ErrNoFunctionList,
			Err:    errors.Join(err, purego.Dlclose(handle)),
		}
	}
	libraries.byHandle[handle] = lib
	return lib, nil
}

// readFunctionList asks the library behind handle for its function list, by
// C_GetFunctionList, the one symbol every PKCS#11 module exports.
func readFunctionList(handle uintptr) (*library, error) {
	getFunctionList, err := purego.Dlsym(handle, functionNames[fnGetFunctionList])
	if err != nil {
		return nil, err
	}
	lib := &library{}
	// The module writes the address of its list into the cell. Reading the
	// cell as a pointer gives the list without turning a number into one.
	err = withLocked(func(cell *struct{ list *functionList }) error {
		rv, _, _ := purego.SyscallN(getFunctionList, addressOf(cell))
		if err := answered(fnGetFunctionList, ulong(rv)); err != nil {
			return err
		}
		if cell.list == nil {
			return &errs.Message{Msg: "C_GetFunctionList answered CKR_OK and no list"}
		}
		// The version stands alone in the first bytes of the list. Nothing
		// after it is read before it says that there is something.
		if v := *(*version)(unsafe.Pointer(cell.list)); !v.hasFunctionList() {
			return &errs.Message{Msg: fmt.Sprintf("the function list is of version %d.%d, which this package does not know", v.major, v.minor)}
		}
		lib.functions = cell.list.functions
		return nil
	})
	if err != nil {
		return nil, err
	}
	return lib, nil
}

// initialize initializes the module, and reports whether it did. It can have
// done so and return an error: that the memory of the arguments could not be
// released. path is the name the user gave, for the error.
func (l *library) initialize(path string) (bool, error) {
	var rv ulong
	called := false
	err := withLocked(func(args *initializeArgs) error {
		args.flags = ckfOSLockingOK
		rv, called = l.call(fnInitialize, addressOf(args)), true
		return nil
	})
	if !called {
		return false, err
	}
	switch rv {
	case ckrOK:
		return true, err
	case ckrCryptokiAlreadyInitialized:
		// Another part of the program initialized the module, or a C_Finalize
		// of its counted users failed: pkcs11module knows which.
		return false, err
	case ckrCantLock:
		return false, errors.Join(&ModuleError{Path: path, Reason: ErrNoOSLocking, Err: answered(fnInitialize, rv)}, err)
	default:
		return false, errors.Join(answered(fnInitialize, rv), err)
	}
}

// finalize finalizes the module.
func (l *library) finalize() error {
	return answered(fnFinalize, l.call(fnFinalize, 0))
}

// call calls f in the module. A function the module leaves out of its list
// answers CKR_FUNCTION_NOT_SUPPORTED, which is what the specification has a
// stub in its place answer.
func (l *library) call(f function, args ...uintptr) ulong {
	entry := l.functions[f]
	if entry == 0 {
		return ckrFunctionNotSupported
	}
	rv, _, _ := purego.SyscallN(entry, args...)
	return ulong(rv)
}
