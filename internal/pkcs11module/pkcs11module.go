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

// ErrInUse is what [Alone] answers for a module that has another user.
var ErrInUse = errors.New("pkcs11module: the module has another user in this process")

// Hold is one user's hold on an initialized module.
type Hold struct {
	entry    *entry
	finalize func() error
	foreign  bool

	mu       sync.Mutex
	released bool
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
// user finalizes it again.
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

// Foreign reports whether the module was initialized by a part of the program
// that takes no hold here. Nothing is known then of how it was initialized.
func (h *Hold) Foreign() bool { return h.foreign }

// Release gives the hold back. The last user's release finalizes the module,
// unless it is foreign, and returns what that answered. A second release does
// nothing.
func (h *Hold) Release() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.released {
		return nil
	}
	h.released = true

	e := h.entry
	e.mu.Lock()
	defer e.mu.Unlock()
	defer leave(e)
	e.holds--
	if e.holds > 0 || !e.initialized {
		return nil
	}
	return e.finalize(h.finalize)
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
	// no finalize has succeeded since.
	initialized bool
}

// initialize runs the first user's initialize. The caller holds e.mu.
func (e *entry) initialize(initialize func() (bool, error), finalize func() error) error {
	initialized, err := initialize()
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
	if err == nil {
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

// enter returns the entry of the module in file, and keeps it in the table
// until [leave].
func enter(file string) *entry {
	name, info := identify(file)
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

// identify returns the text that names the module, and its file if the text is
// a path to one.
func identify(file string) (string, os.FileInfo) {
	if !strings.ContainsAny(file, "/"+string(filepath.Separator)) {
		return file, nil
	}
	name, err := filepath.Abs(file)
	if err != nil {
		name = file
	}
	info, err := os.Stat(file)
	if err != nil {
		// The module's own loader reports what is wrong with the path.
		return name, nil
	}
	return name, info
}

// find returns the entry of the module, or nil. The name goes first: the
// dynamic loader too returns the module it has under a path, also after
// another file took its place. The caller holds the table.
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
