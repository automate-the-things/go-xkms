// Package pkcs11module counts the users of each PKCS#11 module in the process.
//
// C_Initialize and C_Finalize count for the whole process: a part of the
// program that finalizes a module ends the use of every other part. The users
// of a module therefore take a [Hold] on it here. The first one initializes
// the module, and the last one finalizes it, if one of them initialized it.
//
// The package calls no module itself and needs neither cgo nor a build tag,
// since its users reach their modules in different ways. Each hands in how it
// initializes and finalizes.
//
// Nothing is known of how a part of the program that takes no hold here
// initialized a module: it may have left the module to assume that calls come
// one at a time. The users of such a foreign module make their calls through
// [Call]. One that cannot do so for every call takes [AcquireOwned], which
// refuses the module.
//
// Two paths to one file name one module. A name without a slash is searched
// for by the dynamic loader, in places this package does not know, so it is
// known by its text alone: the package cannot see that such a name and a path
// are one module, and counts them apart. The one of the two that comes second
// finds the module initialized, by a user that is foreign to it.
package pkcs11module

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

var (
	// ErrInUse is what [Alone] and [Hold.Alone] answer for a module that has
	// another user.
	ErrInUse = errors.New("pkcs11module: the module has another user in this process")

	// ErrForeign is what [AcquireOwned] answers for a foreign module.
	ErrForeign = errors.New("pkcs11module: a part of the program that does not share the module initialized it")

	// ErrNotInitialized is what a finalize answers when the module was not
	// initialized any more. See [Finalizer].
	ErrNotInitialized = errors.New("pkcs11module: the module was finalized by another part of the program")
)

// ckrCryptokiNotInitialized is CKR_CRYPTOKI_NOT_INITIALIZED.
const ckrCryptokiNotInitialized = 0x190

// Hold is one user's hold on an initialized module.
type Hold struct {
	entry    *entry
	finalize func() error
	foreign  bool

	mu       sync.Mutex
	released bool
	// failed is whether the release could not finalize the module.
	failed bool
}

// Acquire adds a user to the module in file and returns once it is
// initialized. The caller gives the hold back with [Hold.Release].
//
// The first user calls initialize, which reports whether its C_Initialize
// initialized the module. True with an error says that it did and that
// something failed after it: the module is finalized again. False without an
// error says that the module was initialized already. A user that joins others
// calls nothing.
//
// finalize is called at most once at a time, by the last user. One that fails
// leaves the module recorded as initialized by these users, and the next last
// user finalizes it again. An error that is [ErrNotInitialized] says that
// there is nothing left to finalize: the record is cleared, and the error
// returned.
//
// Both run with the module locked, so they do not acquire or release it.
func Acquire(file string, initialize func() (initialized bool, err error), finalize func() error) (*Hold, error) {
	e := enter(file)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.holds == 0 {
		if err := e.initialize(initialize, finalize); err != nil {
			leave(e)
			return nil, err
		}
	}
	e.holds++
	return &Hold{entry: e, finalize: finalize, foreign: !e.initialized}, nil
}

// AcquireOwned is [Acquire] for a user that cannot make each of its calls
// through [Call]. It returns [ErrForeign] for a foreign module.
func AcquireOwned(file string, initialize func() (initialized bool, err error), finalize func() error) (*Hold, error) {
	h, err := Acquire(file, initialize, finalize)
	if err != nil {
		return nil, err
	}
	if h.Foreign() {
		return nil, errors.Join(ErrForeign, h.Release())
	}
	return h, nil
}

// Finalizer returns finalize with its CKR_CRYPTOKI_NOT_INITIALIZED answer
// marked as [ErrNotInitialized]. E is the type of the errors that carry the
// module's return value.
func Finalizer[E interface {
	error
	~uint | ~uint32 | ~uint64 | ~uintptr
}](finalize func() error) func() error {
	return func() error {
		err := finalize()
		var answer E
		if errors.As(err, &answer) && answer == ckrCryptokiNotInitialized {
			return errors.Join(ErrNotInitialized, err)
		}
		return err
	}
}

// Call runs call, which calls the module, and returns what it returned. In a
// foreign module the calls of all users run one at a time, and call does not
// use Call itself. In any other they run side by side.
func Call[T any](h *Hold, call func() T) T {
	if h.foreign {
		h.entry.single.Lock()
		defer h.entry.single.Unlock()
	}
	return call()
}

// Foreign reports whether the module was initialized by a part of the program
// that takes no hold here. Nothing is known then of how it was initialized.
func (h *Hold) Foreign() bool { return h.foreign }

// Release gives the hold back. The last user's release finalizes the module,
// unless it is foreign, and returns what that answered. A second release gives
// nothing back. After one that could not finalize the module it tries that
// again, unless another user has come or has finalized the module since.
func (h *Hold) Release() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.released && !h.failed {
		return nil
	}

	e := h.entry
	e.mu.Lock()
	defer e.mu.Unlock()
	if h.released {
		reenter(e)
	} else {
		e.holds--
		h.released = true
	}
	defer leave(e)
	h.failed = false
	if e.holds > 0 || !e.initialized {
		return nil
	}
	err := e.finalize(h.finalize)
	h.failed = err != nil
	return err
}

// Alone calls use while the holder is the module's only user. It returns
// [ErrInUse], and does not call use, when the module has another user, a
// foreign one included, or the hold was given back. A user that comes while
// use runs waits for its end.
//
// use does not acquire or release the module.
func (h *Hold) Alone(use func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.entry
	e.mu.Lock()
	defer e.mu.Unlock()
	if h.released || h.foreign || e.holds > 1 {
		return ErrInUse
	}
	return use()
}

// Alone initializes the module in file, calls use, and finalizes the module.
// It returns [ErrInUse], and does not call use, when the module has another
// user. A user that comes while use runs waits for its end.
//
// initialize and finalize are those of [Acquire]. use does not acquire the
// module.
func Alone(file string, initialize func() (initialized bool, err error), finalize, use func() error) (err error) {
	e := enter(file)
	e.mu.Lock()
	defer e.mu.Unlock()
	defer leave(e)
	if e.holds > 0 {
		return ErrInUse
	}
	if err := e.initialize(initialize, finalize); err != nil {
		return err
	}
	if !e.initialized {
		return ErrInUse
	}
	defer func() { err = errors.Join(err, e.finalize(finalize)) }()
	return use()
}

// entry is the record of one module.
type entry struct {
	// names are the texts the module was asked for by, and info is its file,
	// nil when it has none that this package can see. refs counts the users
	// and those that wait to be one. All three are guarded by the table.
	names []string
	info  os.FileInfo
	refs  int

	// mu guards the members below and is held through initialize and
	// finalize, so that neither runs beside the other.
	mu sync.Mutex
	// holds counts the users.
	holds int
	// initialized is whether a user of this package initialized the module and
	// no finalize has succeeded, or found it finalized, since.
	initialized bool

	// single is held through each [Call] in a foreign module.
	single sync.Mutex
}

// initialize runs the first user's initialize. The caller holds e.mu.
func (e *entry) initialize(initialize func() (bool, error), finalize func() error) error {
	// The module may be foreign, and other users may be calling it.
	e.single.Lock()
	initialized, err := initialize()
	e.single.Unlock()
	if initialized {
		e.initialized = true
		if err != nil {
			err = errors.Join(err, e.finalize(finalize))
		}
	}
	return err
}

// finalize runs a user's finalize. The caller holds e.mu.
func (e *entry) finalize(finalize func() error) error {
	err := finalize()
	if err == nil || errors.Is(err, ErrNotInitialized) {
		e.initialized = false
	}
	return err
}

// table holds the entry of each module that is in use, or that is still
// recorded as initialized. Its lock is never held while a module is called or
// a file is looked up, so a slow module does not hold up another.
var table struct {
	sync.Mutex
	entries []*entry
}

// enter returns the entry of the module in the file name, and keeps it in the table
// until [leave].
func enter(name string) *entry {
	info := identify(name)
	table.Lock()
	defer table.Unlock()
	e := find(name, info)
	if e == nil {
		e = &entry{info: info}
		table.entries = append(table.entries, e)
	}
	if !slices.Contains(e.names, name) {
		e.names = append(e.names, name)
	}
	e.refs++
	return e
}

// reenter is [enter] for an entry that the caller has. The caller holds e.mu.
func reenter(e *entry) {
	table.Lock()
	defer table.Unlock()
	e.refs++
}

// leave undoes one [enter], and drops an entry that nothing needs any more.
// The caller holds e.mu.
func leave(e *entry) {
	table.Lock()
	defer table.Unlock()
	e.refs--
	if e.refs > 0 || e.initialized {
		return
	}
	table.entries = slices.DeleteFunc(table.entries, func(other *entry) bool { return other == e })
}

// identify returns the file of the module, or nil if the text is no path to
// one. The operating system resolves the path, as it does for the dynamic
// loader: the text alone does not say which directory a ".." after a symbolic
// link leads to.
func identify(file string) os.FileInfo {
	if !strings.ContainsAny(file, "/"+string(filepath.Separator)) {
		return nil
	}
	info, err := os.Stat(file)
	if err != nil {
		// The module's own loader reports what is wrong with the path.
		return nil
	}
	return info
}

// find returns the entry of the module, or nil. The name goes first, letter by
// letter: the dynamic loader too returns the module it has under a path, also
// after another file took its place. The caller holds the table.
func find(name string, info os.FileInfo) *entry {
	for _, e := range table.entries {
		if slices.Contains(e.names, name) {
			return e
		}
	}
	for _, e := range table.entries {
		if e.info != nil && info != nil && os.SameFile(e.info, info) {
			return e
		}
	}
	return nil
}
