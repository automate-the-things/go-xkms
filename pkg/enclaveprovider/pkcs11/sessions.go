package pkcs11

import (
	"context"
	"errors"
	"sync"
	"unsafe"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// cryptoki is one user's hold on an initialized PKCS#11 module. [module] is
// the one of a program; the unit tests have a token of their own behind it.
type cryptoki interface {
	// call calls a function of the module. An argument that is an address is
	// one of locked memory (see [withLocked]).
	call(f function, args ...uintptr) ulong
	// close ends the hold. A second close does nothing.
	close() error
}

// sessions is the bounded set of sessions one [Token] has with its token.
// Each call takes one for itself, since a session carries one operation at a
// time. Its methods are safe for concurrent use.
type sessions struct {
	module cryptoki
	slot   ulong

	// free holds the sessions no call uses, and has room for all of them.
	// ckInvalidHandle stands for one that is still to be opened.
	free chan ulong

	closing   chan struct{}
	closeOnce sync.Once

	// unclosed holds the sessions no call uses any more and the token has not
	// confirmed closed. Each is tried again until it has, or until the module
	// answers that it was finalized.
	mu       sync.Mutex
	unclosed []ulong
}

// openSessions opens size sessions, or as many as the token still allows when
// that is at least one: other users of the token count against its limit.
func openSessions(module cryptoki, slot ulong, size int) (*sessions, error) {
	s := &sessions{module: module, slot: slot, closing: make(chan struct{})}
	var opened []ulong
	for range size {
		session, err := s.open()
		if err != nil {
			if len(opened) > 0 && failedWith(err, ckrSessionCount) {
				break
			}
			return nil, errors.Join(err, s.end(opened...))
		}
		opened = append(opened, session)
	}
	s.free = make(chan ulong, len(opened))
	for _, session := range opened {
		s.free <- session
	}
	return s, nil
}

// use calls fn with a session no other call uses. It waits for one until ctx
// ends or the set is closed. When fn fails its session is replaced, because
// an operation may still be open in it.
func (s *sessions) use(ctx context.Context, fn func(session ulong) error) (err error) {
	session, err := s.take(ctx)
	if err != nil {
		return err
	}
	sound := false
	defer func() {
		if !sound {
			var endErr error
			session, endErr = s.replace(session)
			err = errors.Join(err, endErr)
		}
		s.free <- session
	}()
	if session == ckInvalidHandle {
		if session, err = s.fill(); err != nil {
			return err
		}
	}
	if err := fn(session); err != nil {
		return err
	}
	sound = true
	return nil
}

func (s *sessions) take(ctx context.Context) (ulong, error) {
	if err := ctx.Err(); err != nil {
		return ckInvalidHandle, err
	}
	select {
	case <-s.closing:
		return ckInvalidHandle, ErrClosed
	default:
	}
	select {
	case session := <-s.free:
		return session, nil
	case <-s.closing:
		return ckInvalidHandle, ErrClosed
	case <-ctx.Done():
		return ckInvalidHandle, ctx.Err()
	}
}

// replace closes session and gives the one that takes its place. The new one
// is opened first: closing the process's last session with a token ends the
// login. If the token opens none now, the place stays empty, and the next
// call to take it opens its session or reports why it cannot. A session that
// does not close is no longer used, and is left to [sessions.end] to try again.
func (s *sessions) replace(session ulong) (ulong, error) {
	if session == ckInvalidHandle {
		return ckInvalidHandle, nil
	}
	next, err := s.open()
	if err != nil {
		next = ckInvalidHandle
	}
	return next, s.end(session)
}

// fill opens the session of an empty place. One that is still to be closed
// counts against the token's limit, so where that limit is reached fill tries
// those closes again and opens once more. If that fails too, it also answers
// why they did not close.
func (s *sessions) fill() (ulong, error) {
	session, err := s.open()
	if !failedWith(err, ckrSessionCount) {
		return session, err
	}
	endErr := s.end()
	if session, err = s.open(); err != nil {
		return ckInvalidHandle, errors.Join(err, endErr)
	}
	return session, nil
}

// open opens a read-only session.
func (s *sessions) open() (ulong, error) {
	session := ckInvalidHandle
	err := withLocked(func(handle *ulong) error {
		rv := s.module.call(fnOpenSession, uintptr(s.slot), uintptr(ckfSerialSession), 0, 0, addressOf(handle))
		if err := answered(fnOpenSession, rv); err != nil {
			return err
		}
		session = *handle
		return nil
	})
	return session, err
}

// end closes the sessions given and those that did not close before. One the
// token does not know, or has closed already, is no failure. It keeps each of
// the others for the next end, and answers why it did not close.
//
// A module that answers CKR_CRYPTOKI_NOT_INITIALIZED was finalized, and every
// session it had ended with that. end answers this once and keeps none.
func (s *sessions) end(ended ...ulong) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var unclosed []ulong
	for _, session := range append(s.unclosed, ended...) {
		failure := answered(fnCloseSession, s.module.call(fnCloseSession, uintptr(session)))
		if failure == nil || failedWith(failure, ckrSessionHandleInvalid) || failedWith(failure, ckrSessionClosed) {
			continue
		}
		err = errors.Join(err, failure)
		if failedWith(failure, ckrCryptokiNotInitialized) {
			unclosed = nil
			break
		}
		unclosed = append(unclosed, session)
	}
	s.unclosed = unclosed
	return err
}

// ended reports whether no session is left for the next end.
func (s *sessions) ended() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.unclosed) == 0
}

// close turns waiting and later calls away with [ErrClosed], waits for those
// that hold a session, and closes every session. After an error it can be
// called again, and tries those that [sessions.end] kept. Where it kept none,
// it does nothing.
func (s *sessions) close() error {
	// Another close waits here until this one has every session.
	s.closeOnce.Do(func() {
		close(s.closing)
		var ended []ulong
		for range cap(s.free) {
			if session := <-s.free; session != ckInvalidHandle {
				ended = append(ended, session)
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.unclosed = append(s.unclosed, ended...)
	})
	return s.end()
}

// answered is nil for CKR_OK and a [TokenError] for any other value.
func answered(f function, rv ulong) error {
	if rv == ckrOK {
		return nil
	}
	return &TokenError{Function: functionNames[f], Value: uint64(rv)}
}

// failedWith reports whether err is a function's answer rv.
func failedWith(err error, rv ulong) bool {
	var failed *TokenError
	return errors.As(err, &failed) && failed.Value == uint64(rv)
}

// lockedAlign is the alignment of the memory of withLocked, that of the
// strictest C type.
const lockedAlign = 16

// withLocked calls fn with a zeroed T in locked memory outside the Go heap,
// and wipes and releases it when fn returns. The module may read and write it
// during fn; fn keeps no reference to it. T holds no pointer into the Go heap.
func withLocked[T any](fn func(*T) error) error {
	return withLockedBytes(unsafe.Sizeof(*new(T)), func(view []byte) error {
		return fn((*T)(unsafe.Pointer(unsafe.SliceData(view))))
	})
}

// withLockedBytes is [withLocked] for size bytes, which is not zero.
func withLockedBytes(size uintptr, fn func([]byte) error) error {
	allocator, err := enclave.ProcessAllocator()
	if err != nil {
		return &errs.Joined{Lead: ErrLockedMemory, Cause: err}
	}
	// The allocator may place the memory against its end, so its size is
	// rounded up to keep its start aligned.
	memory, err := allocator.NewSized(int((size + lockedAlign - 1) &^ (lockedAlign - 1)))
	if err != nil {
		return &errs.Joined{Lead: ErrLockedMemory, Cause: err}
	}
	err = memory.WithBytes(func(view []byte) error { return fn(view[:size]) })
	return errors.Join(err, memory.Destroy())
}

// addressOf is the address of p, which lies in locked memory, as an argument
// of a call.
func addressOf[T any](p *T) uintptr { return uintptr(unsafe.Pointer(p)) }
