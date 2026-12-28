package pkcs11module

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// fakeModule stands for a module: it is initialized or not, and answers as
// C_Initialize and C_Finalize do.
type fakeModule struct {
	mu                     sync.Mutex
	initialized            bool
	initializes, finalizes int
	initializeErr          error
	finalizeErrs           []error
}

func (m *fakeModule) initialize() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.initializes++
	if m.initialized {
		return false, nil
	}
	m.initialized = true
	return true, m.initializeErr
}

func (m *fakeModule) finalize() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.finalizes++
	if len(m.finalizeErrs) > 0 {
		err := m.finalizeErrs[0]
		m.finalizeErrs = m.finalizeErrs[1:]
		return err
	}
	m.initialized = false
	return nil
}

func (m *fakeModule) acquire(t *testing.T, file string) *Hold {
	t.Helper()
	h, err := Acquire(file, m.initialize, m.finalize)
	require.NoError(t, err)
	return h
}

// newFile makes a file that stands for a module's, and asserts at the end of
// the test that the table is empty.
func newFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "module.so")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	t.Cleanup(func() {
		table.Lock()
		defer table.Unlock()
		require.Empty(t, table.entries, "an entry that nothing needs was kept")
	})
	return path
}

func TestAcquire_FirstInitializesAndLastFinalizes(t *testing.T) {
	file, m := newFile(t), &fakeModule{}
	first, second := m.acquire(t, file), m.acquire(t, file)
	require.Equal(t, 1, m.initializes)
	require.False(t, first.Foreign())
	require.False(t, second.Foreign())

	require.NoError(t, first.Release())
	require.NoError(t, first.Release(), "a second release gives back no other user's hold")
	require.Zero(t, m.finalizes)
	require.NoError(t, second.Release())
	require.Equal(t, 1, m.finalizes)

	require.NoError(t, m.acquire(t, file).Release())
	require.Equal(t, 2, m.initializes)
	require.Equal(t, 2, m.finalizes)
}

func TestAcquire_ForeignModuleIsNotFinalized(t *testing.T) {
	file, m := newFile(t), &fakeModule{initialized: true}
	first, second := m.acquire(t, file), m.acquire(t, file)
	require.True(t, first.Foreign())
	require.True(t, second.Foreign())
	require.NoError(t, first.Release())
	require.NoError(t, second.Release())
	require.Zero(t, m.finalizes)

	// The next first user asks again: the other part has left meanwhile.
	m.initialized = false
	h := m.acquire(t, file)
	require.False(t, h.Foreign())
	require.NoError(t, h.Release())
	require.Equal(t, 1, m.finalizes)
}

func TestAcquire_InitializeFailure(t *testing.T) {
	failure := errors.New("failed")
	file := newFile(t)

	h, err := Acquire(file, func() (bool, error) { return false, failure }, func() error {
		t.Error("a module that was not initialized is finalized")
		return nil
	})
	require.Nil(t, h)
	require.ErrorIs(t, err, failure)

	m := &fakeModule{initializeErr: failure}
	h, err = Acquire(file, m.initialize, m.finalize)
	require.Nil(t, h)
	require.ErrorIs(t, err, failure)
	require.Equal(t, 1, m.finalizes, "the module was left initialized")
}

// TestAcquire_FailedFinalize: a module that could not be finalized stays
// these users' own, whether a release or a failed initialize left it.
func TestAcquire_FailedFinalize(t *testing.T) {
	refused, failure := errors.New("refused"), errors.New("failed")
	for name, leaveInitialized := range map[string]func(*testing.T, string, *fakeModule){
		"release": func(t *testing.T, file string, m *fakeModule) {
			h := m.acquire(t, file)
			require.ErrorIs(t, h.Release(), refused)
			require.NoError(t, h.Release())
		},
		"initialize": func(t *testing.T, file string, m *fakeModule) {
			m.initializeErr = failure
			_, err := Acquire(file, m.initialize, m.finalize)
			require.ErrorIs(t, err, failure)
			require.ErrorIs(t, err, refused)
		},
		"alone": func(t *testing.T, file string, m *fakeModule) {
			err := Alone(file, m.initialize, m.finalize, func() error { return failure })
			require.ErrorIs(t, err, failure)
			require.ErrorIs(t, err, refused)
		},
	} {
		t.Run(name, func(t *testing.T) {
			file, m := newFile(t), &fakeModule{finalizeErrs: []error{refused}}
			leaveInitialized(t, file, m)
			require.True(t, m.initialized)

			h := m.acquire(t, file)
			require.Equal(t, 2, m.initializes, "the first user did not ask the module")
			require.False(t, h.Foreign())
			require.NoError(t, h.Release())
			require.Equal(t, 2, m.finalizes)
			require.False(t, m.initialized)
		})
	}
}

func TestAlone(t *testing.T) {
	unused := func() error {
		t.Error("use was called")
		return nil
	}

	t.Run("no other user", func(t *testing.T) {
		file, m := newFile(t), &fakeModule{}
		require.NoError(t, Alone(file, m.initialize, m.finalize, func() error {
			require.True(t, m.initialized)
			return nil
		}))
		require.Equal(t, 1, m.finalizes)
	})
	t.Run("another user", func(t *testing.T) {
		file, m := newFile(t), &fakeModule{}
		h := m.acquire(t, file)
		require.ErrorIs(t, Alone(file, m.initialize, m.finalize, unused), ErrInUse)
		require.Equal(t, 1, m.initializes)
		require.Zero(t, m.finalizes)
		require.NoError(t, h.Release())
	})
	t.Run("a foreign user", func(t *testing.T) {
		file, m := newFile(t), &fakeModule{initialized: true}
		require.ErrorIs(t, Alone(file, m.initialize, m.finalize, unused), ErrInUse)
		require.Zero(t, m.finalizes)
	})
	t.Run("initialize fails", func(t *testing.T) {
		file, failure := newFile(t), errors.New("failed")
		require.ErrorIs(t, Alone(file, func() (bool, error) { return false, failure }, unused, unused), failure)
	})
	t.Run("a user that comes meanwhile waits", func(t *testing.T) {
		file, m := newFile(t), &fakeModule{}
		joined := make(chan *Hold, 1)
		require.NoError(t, Alone(file, m.initialize, m.finalize, func() error {
			go func() {
				h, err := Acquire(file, m.initialize, m.finalize)
				if err != nil {
					t.Errorf("acquire: %v", err)
				}
				joined <- h
			}()
			awaitUsers(file, 2)
			require.Empty(t, joined)
			require.Equal(t, 1, m.initializes)
			return nil
		}))
		h := <-joined
		require.Equal(t, 2, m.initializes)
		require.NoError(t, h.Release())
	})
}

// awaitUsers waits until n users hold the module in file or wait for it.
func awaitUsers(file string, n int) {
	name, info := identify(file)
	for {
		table.Lock()
		e := find(name, info)
		reached := e != nil && e.refs >= n
		table.Unlock()
		if reached {
			return
		}
		runtime.Gosched()
	}
}

// TestAcquire_OneModuleUnderSeveralPaths: a link, a relative path and a path
// whose file was replaced name the module that is in use.
func TestAcquire_OneModuleUnderSeveralPaths(t *testing.T) {
	file, m := newFile(t), &fakeModule{}
	directory := filepath.Dir(file)
	link := filepath.Join(directory, "link.so")
	require.NoError(t, os.Symlink(file, link))
	t.Chdir(directory)

	holds := []*Hold{m.acquire(t, file), m.acquire(t, link), m.acquire(t, "./module.so")}
	replacement := filepath.Join(directory, "new.so")
	require.NoError(t, os.WriteFile(replacement, nil, 0o600))
	require.NoError(t, os.Rename(replacement, file))
	holds = append(holds, m.acquire(t, file))

	require.Equal(t, 1, m.initializes)
	for _, h := range holds {
		require.Zero(t, m.finalizes)
		require.NoError(t, h.Release())
	}
	require.Equal(t, 1, m.finalizes)
}

// TestAcquire_NameIsNotAPath: a name without a slash is not the file of that
// name in the working directory, which the dynamic loader does not look at.
func TestAcquire_NameIsNotAPath(t *testing.T) {
	file := newFile(t)
	t.Chdir(filepath.Dir(file))
	byPath, byName := &fakeModule{}, &fakeModule{}
	a, b, c := byPath.acquire(t, file), byName.acquire(t, "module.so"), byName.acquire(t, "module.so")
	require.Equal(t, 1, byPath.initializes)
	require.Equal(t, 1, byName.initializes)
	for _, h := range []*Hold{a, b, c} {
		require.NoError(t, h.Release())
	}
}

// TestAcquire_MissingFile: a path to no file is counted by its text, so that
// the caller's initialize can say what is wrong with it.
func TestAcquire_MissingFile(t *testing.T) {
	file, m := newFile(t)+".missing", &fakeModule{}
	a, b := m.acquire(t, file), m.acquire(t, file)
	require.Equal(t, 1, m.initializes)
	require.NoError(t, a.Release())
	require.NoError(t, b.Release())
}

// TestAcquire_SlowModuleHoldsUpNoOther: while one module is initialized,
// another is acquired and released.
func TestAcquire_SlowModuleHoldsUpNoOther(t *testing.T) {
	slow, other := newFile(t), newFile(t)
	h, err := Acquire(slow, func() (bool, error) {
		m := &fakeModule{}
		return true, m.acquire(t, other).Release()
	}, func() error { return nil })
	require.NoError(t, err)
	require.NoError(t, h.Release())
}

// TestAcquire_Concurrent: no user has the module while it is not initialized.
func TestAcquire_Concurrent(t *testing.T) {
	file := newFile(t)
	var initialized atomic.Bool
	var users sync.WaitGroup
	for range 8 {
		users.Go(func() {
			for range 200 {
				h, err := Acquire(file, func() (bool, error) {
					if initialized.Swap(true) {
						t.Error("initialized twice")
					}
					return true, nil
				}, func() error {
					if !initialized.Swap(false) {
						t.Error("finalized twice")
					}
					return nil
				})
				if err != nil {
					t.Errorf("acquire: %v", err)
					return
				}
				if !initialized.Load() {
					t.Error("a user holds a module that is not initialized")
				}
				if err := h.Release(); err != nil {
					t.Errorf("release: %v", err)
				}
			}
		})
	}
	users.Wait()
	require.False(t, initialized.Load())
}
