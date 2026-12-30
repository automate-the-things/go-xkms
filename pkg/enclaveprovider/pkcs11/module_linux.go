package pkcs11

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// This file is the only one that imports the loader; a build gate
// (internal/buildgates) holds that.

// module is one user's hold on a PKCS#11 module that is loaded and
// initialized. Its methods are safe for concurrent use.
type module struct {
	lib *library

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
	if err := lib.acquire(path); err != nil {
		return nil, err
	}
	return &module{lib: lib}, nil
}

// call calls f and returns what it answered. Every argument that is an
// address is one of locked memory (see [withLocked]). After close it answers
// CKR_CRYPTOKI_NOT_INITIALIZED and does not reach the module.
func (m *module) call(f function, args ...uintptr) ulong {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ckrCryptokiNotInitialized
	}
	return m.lib.call(f, args...)
}

// close ends this user's hold once its calls have returned. The last user's
// close finalizes the module, if this package initialized it. A second close
// does nothing.
func (m *module) close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	return m.lib.release()
}

// library is a PKCS#11 module mapped into the process.
type library struct {
	functions [functionCount]uintptr

	// mu guards the members below, and is held through C_Initialize and
	// C_Finalize so that neither runs beside the other.
	mu sync.Mutex
	// users counts the open modules.
	users int
	// initialized is whether this package's C_Initialize initialized the
	// module, so that finalizing it is this package's to do.
	initialized bool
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
		lib.functions = cell.list.functions
		return nil
	})
	if err != nil {
		return nil, err
	}
	return lib, nil
}

// acquire adds a user and initializes the module for the first one. path is
// the name that user gave, for the error.
func (l *library) acquire(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.users == 0 {
		var rv ulong
		err := withLocked(func(args *initializeArgs) error {
			args.flags = ckfOSLockingOK
			rv = l.call(fnInitialize, addressOf(args))
			return nil
		})
		if err != nil {
			return err
		}
		switch rv {
		case ckrCryptokiAlreadyInitialized:
			// Another part of the program uses the module, and it is that
			// part's to finalize.
		case ckrCantLock:
			return &ModuleError{Path: path, Reason: ErrNoOSLocking, Err: answered(fnInitialize, rv)}
		default:
			if err := answered(fnInitialize, rv); err != nil {
				return err
			}
			l.initialized = true
		}
	}
	l.users++
	return nil
}

// release takes a user away, and finalizes the module after the last one if
// this package initialized it.
func (l *library) release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.users--
	if l.users > 0 || !l.initialized {
		return nil
	}
	l.initialized = false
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

// answered is nil for CKR_OK and a [TokenError] for any other value.
func answered(f function, rv ulong) error {
	if rv == ckrOK {
		return nil
	}
	return &TokenError{Function: functionNames[f], Value: uint64(rv)}
}

// lockedAlign is the alignment of the memory of withLocked, that of the
// strictest C type.
const lockedAlign = 16

// withLocked calls fn with a zeroed T in locked memory outside the Go heap,
// and wipes and releases it when fn returns. The module may read and write it
// during fn; fn keeps no reference to it. T holds no pointer into the Go heap.
func withLocked[T any](fn func(*T) error) error {
	allocator, err := enclave.ProcessAllocator()
	if err != nil {
		return &errs.Joined{Lead: ErrLockedMemory, Cause: err}
	}
	// The allocator may place the memory against its end, so its size is
	// rounded up to keep its start aligned.
	size := (unsafe.Sizeof(*new(T)) + lockedAlign - 1) &^ (lockedAlign - 1)
	memory, err := allocator.NewSized(int(size))
	if err != nil {
		return &errs.Joined{Lead: ErrLockedMemory, Cause: err}
	}
	err = memory.WithBytes(func(view []byte) error {
		return fn((*T)(unsafe.Pointer(unsafe.SliceData(view))))
	})
	return errors.Join(err, memory.Destroy())
}

// addressOf is the address of p, which lies in locked memory, as an argument
// of a call.
func addressOf[T any](p *T) uintptr { return uintptr(unsafe.Pointer(p)) }
