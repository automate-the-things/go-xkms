package pkcs11module

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
			require.ErrorIs(t, m.acquire(t, file).Release(), refused)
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

// TestRelease_TriesAFailedFinalizeAgain: a second release reports what the
// module answers then, and leaves a module alone that has a user again.
func TestRelease_TriesAFailedFinalizeAgain(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	file, m := newFile(t), &fakeModule{finalizeErrs: []error{first, second}}
	h := m.acquire(t, file)
	require.ErrorIs(t, h.Release(), first)
	require.ErrorIs(t, h.Release(), second)

	user := m.acquire(t, file)
	require.NoError(t, h.Release())
	require.Equal(t, 2, m.finalizes, "the module of another user was finalized")
	require.NoError(t, user.Release())
	require.Equal(t, 3, m.finalizes)
	require.NoError(t, h.Release())
	require.Equal(t, 3, m.finalizes)

	m.finalizeErrs = []error{first}
	h = m.acquire(t, file)
	require.ErrorIs(t, h.Release(), first)
	require.NoError(t, h.Release())
	require.Equal(t, 5, m.finalizes)
	require.False(t, m.initialized)
}

// returnValue is an error that carries a module's return value.
type returnValue uint

func (v returnValue) Error() string { return "return value" }

// TestAcquire_FinalizedByAnother: after CKR_CRYPTOKI_NOT_INITIALIZED the
// module is nobody's, and the one who initializes it next is its owner.
func TestAcquire_FinalizedByAnother(t *testing.T) {
	gone := returnValue(ckrCryptokiNotInitialized)
	file, m := newFile(t), &fakeModule{finalizeErrs: []error{gone}}
	h, err := Acquire(file, m.initialize, Finalizer[returnValue](m.finalize))
	require.NoError(t, err)
	err = h.Release()
	require.ErrorIs(t, err, ErrNotInitialized)
	require.ErrorIs(t, err, gone)
	require.NoError(t, h.Release())
	require.Equal(t, 1, m.finalizes)

	// The module stands initialized, now by the other part of the program.
	h = m.acquire(t, file)
	require.True(t, h.Foreign())
	require.NoError(t, h.Release())
	require.Equal(t, 1, m.finalizes, "a foreign module was finalized")
}

func TestFinalizer_OtherAnswers(t *testing.T) {
	require.NoError(t, Finalizer[returnValue](func() error { return nil })())
	err := Finalizer[returnValue](func() error { return returnValue(5) })()
	require.ErrorIs(t, err, returnValue(5))
	require.NotErrorIs(t, err, ErrNotInitialized)
}

func TestAcquireOwned(t *testing.T) {
	file, m := newFile(t), &fakeModule{initialized: true}
	h, err := AcquireOwned(file, m.initialize, m.finalize)
	require.ErrorIs(t, err, ErrForeign)
	require.Nil(t, h)
	require.Zero(t, m.finalizes)

	m.initialized = false
	h, err = AcquireOwned(file, m.initialize, m.finalize)
	require.NoError(t, err)
	require.NoError(t, h.Release())

	failure := errors.New("failed")
	_, err = AcquireOwned(file, func() (bool, error) { return false, failure }, m.finalize)
	require.ErrorIs(t, err, failure)
}

// TestCall: the calls of two users overlap in a module of their own, and do
// not in a foreign one.
func TestCall(t *testing.T) {
	for name, foreign := range map[string]bool{"own": false, "foreign": true} {
		t.Run(name, func(t *testing.T) {
			file, m := newFile(t), &fakeModule{initialized: foreign}
			first, second := m.acquire(t, file), m.acquire(t, file)
			inside, done := make(chan struct{}), make(chan struct{})
			Call(first, func() error {
				go func() {
					defer close(done)
					Call(second, func() error {
						close(inside)
						return nil
					})
				}()
				if !foreign {
					<-inside
					return nil
				}
				select {
				case <-inside:
					t.Error("two calls overlap in a foreign module")
				case <-time.After(50 * time.Millisecond):
				}
				return nil
			})
			<-done
			require.Equal(t, 7, Call(first, func() int { return 7 }))
			require.NoError(t, first.Release())
			require.NoError(t, second.Release())
		})
	}
}

func TestHoldAlone(t *testing.T) {
	unused := func() error {
		t.Error("use was called")
		return nil
	}
	file, m := newFile(t), &fakeModule{}
	h, other := m.acquire(t, file), m.acquire(t, file)
	require.ErrorIs(t, h.Alone(unused), ErrInUse)
	require.NoError(t, other.Release())

	failure := errors.New("failed")
	joined := make(chan *Hold, 1)
	require.ErrorIs(t, h.Alone(func() error {
		go func() { joined <- m.acquire(t, file) }()
		awaitUsers(file, 2)
		require.Empty(t, joined)
		return failure
	}), failure)
	require.NoError(t, (<-joined).Release())
	require.NoError(t, h.Release())
	require.ErrorIs(t, h.Alone(unused), ErrInUse, "the hold was given back")
	require.Equal(t, 1, m.initializes)

	m.initialized = true
	h = m.acquire(t, file)
	require.ErrorIs(t, h.Alone(unused), ErrInUse, "the module is foreign")
	require.NoError(t, h.Release())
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
	info := identify(file)
	for {
		table.Lock()
		e := find(file, info)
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

// TestAcquire_ParentOfALink: "link/.." is the parent of the directory the link
// leads to, not the directory the link is in.
func TestAcquire_ParentOfALink(t *testing.T) {
	near, far := newFile(t), newFile(t)
	below := filepath.Join(filepath.Dir(far), "below")
	require.NoError(t, os.Mkdir(below, 0o700))
	link := filepath.Join(filepath.Dir(near), "link")
	require.NoError(t, os.Symlink(below, link))
	across := link + "/../module.so"

	nearModule, farModule := &fakeModule{}, &fakeModule{}
	holds := []*Hold{nearModule.acquire(t, near), farModule.acquire(t, across), farModule.acquire(t, far)}
	require.Equal(t, 1, nearModule.initializes)
	require.Equal(t, 1, farModule.initializes, "two modules were counted as one, or one as two")
	for _, h := range holds {
		require.NoError(t, h.Release())
	}
	require.Equal(t, 1, nearModule.finalizes)
	require.Equal(t, 1, farModule.finalizes)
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
