package pkcs11

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

// fakeSessions is a set of size sessions with the token of newFake.
func fakeSessions(t *testing.T, m *fakeModule, size int) *sessions {
	t.Helper()
	module, err := m.load("")
	require.NoError(t, err)
	s, err := openSessions(module, m.tokens[0].slot, size)
	require.NoError(t, err)
	return s
}

// TestSessions_WaiterLeavesWithItsContext: a call with no session free waits,
// leaves when its context ends, and takes no session with it.
func TestSessions_WaiterLeavesWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := fakeSessions(t, newFake(), 1)
		ctx, cancel := context.WithCancel(context.Background())
		left := make(chan error, 1)
		require.NoError(t, s.use(context.Background(), func(ulong) error {
			go func() {
				left <- s.use(ctx, func(ulong) error {
					t.Error("the waiter was given a session in use")
					return nil
				})
			}()
			synctest.Wait()
			require.Empty(t, left, "the call did not wait")
			cancel()
			require.ErrorIs(t, <-left, context.Canceled)
			return nil
		}))
		ran := false
		require.NoError(t, s.use(context.Background(), func(ulong) error { ran = true; return nil }))
		require.True(t, ran)
		require.NoError(t, s.close())
	})
}

// TestSessions_FailedOneIsReplaced: the session of a failed call is closed
// and another takes its place. The login lives on where the session was the
// only one, and a call that panics gives its place back.
func TestSessions_FailedOneIsReplaced(t *testing.T) {
	m, config := newFake(), fakeConfig(t)
	config.Sessions = 1
	token := openFake(t, m, config)
	failure := errors.New("the call failed")
	var used []ulong
	call := func(err error) error {
		return token.sessions.use(context.Background(), func(session ulong) error {
			used = append(used, session)
			return err
		})
	}
	require.NoError(t, call(nil))
	require.ErrorIs(t, call(failure), failure)
	require.NoError(t, call(nil))
	require.Equal(t, used[0], used[1], "a sound session is kept")
	require.NotEqual(t, used[1], used[2])
	require.NotContains(t, m.sessions, used[1])
	require.Len(t, m.sessions, 1)
	require.True(t, m.tokens[0].loggedIn, "the login ended with the session")

	require.Panics(t, func() {
		_ = token.sessions.use(context.Background(), func(ulong) error { panic("in the call") })
	})
	require.NoError(t, call(nil))
	require.Len(t, m.sessions, 1)
}

// TestSessions_ReplacementOpenedLater: where the token opens no session for a
// failed one, the next call opens it, or reports why it cannot.
func TestSessions_ReplacementOpenedLater(t *testing.T) {
	m := newFake()
	s := fakeSessions(t, m, 1)
	failure := errors.New("the call failed")
	m.answers[fnOpenSession] = 0x30 // CKR_DEVICE_ERROR
	require.ErrorIs(t, s.use(context.Background(), func(ulong) error { return failure }), failure)
	require.Empty(t, m.sessions)
	err := s.use(context.Background(), func(ulong) error { t.Error("there is no session"); return nil })
	require.True(t, failedWith(err, 0x30), "%v", err)

	delete(m.answers, fnOpenSession)
	require.NoError(t, s.use(context.Background(), func(session ulong) error {
		require.Contains(t, m.sessions, session)
		return nil
	}))
	require.NoError(t, s.close())
	require.Empty(t, m.sessions)
}

// TestSessions_TokenLimit: the set is never larger than the token allows, by
// the limit it states or by the one it runs into.
func TestSessions_TokenLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		limit      ulong
		others     int
		configured int
		want       int
	}{
		"default":                {ckEffectivelyInfinite, 0, 0, defaultSessions},
		"configured":             {ckEffectivelyInfinite, 0, 3, 3},
		"not stated":             {ckUnavailableInformation, 0, 3, 3},
		"the token's":            {2, 0, 0, 2},
		"above the configured":   {20, 0, 3, 3},
		"shared with other uses": {5, 3, 0, 2},
	} {
		t.Run(name, func(t *testing.T) {
			m, config := newFake(), fakeConfig(t)
			for range tc.others {
				m.loginAsAnother()
			}
			m.tokens[0].info.maxSessionCount = tc.limit
			config.Sessions = tc.configured
			token := openFake(t, m, config)
			require.Equal(t, tc.want, cap(token.sessions.free))
			require.Len(t, m.sessions, tc.want+tc.others)
			if tc.others == 0 {
				require.Equal(t, tc.want, m.calls[fnOpenSession], "the limit the token states was run into")
			}
		})
	}

	t.Run("none left", func(t *testing.T) {
		m := newFake()
		m.loginAsAnother()
		m.tokens[0].info.maxSessionCount = 1
		require.True(t, failedWith(refuseFake(t, m, fakeConfig(t)), ckrSessionCount))
	})
}

// TestSessions_OpenFailsPartWay: a failure other than the limit refuses the
// set and closes the sessions it had.
func TestSessions_OpenFailsPartWay(t *testing.T) {
	m := newFake()
	m.before = func(f function) {
		if f == fnOpenSession && m.calls[f] == 2 {
			m.answers[f] = 0x30
		}
	}
	s, err := openSessions(&fakeUser{fakeModule: m}, 7, 4)
	require.Nil(t, s)
	require.True(t, failedWith(err, 0x30), "%v", err)
	require.Empty(t, m.sessions)
}

// TestSessions_CloseWaits: close turns away the calls that wait, and closes
// the sessions once the call that holds one is done.
func TestSessions_CloseWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFake()
		s := fakeSessions(t, m, 1)
		waiter, closed := make(chan error, 1), make(chan error, 1)
		require.NoError(t, s.use(context.Background(), func(session ulong) error {
			go func() { waiter <- s.use(context.Background(), func(ulong) error { return nil }) }()
			synctest.Wait()
			go func() { closed <- s.close() }()
			require.ErrorIs(t, <-waiter, ErrClosed)
			synctest.Wait()
			require.Empty(t, closed, "close did not wait")
			require.Contains(t, m.sessions, session)
			return nil
		}))
		require.NoError(t, <-closed)
		require.Empty(t, m.sessions)
		require.ErrorIs(t, s.use(context.Background(), func(ulong) error { return nil }), ErrClosed)
		require.NoError(t, s.close())
	})
}

// TestSessions_CloseReports: a session the token has closed already is no
// failure, and any other answer is reported.
func TestSessions_CloseReports(t *testing.T) {
	for answer, reported := range map[ulong]bool{ckrSessionHandleInvalid: false, ckrSessionClosed: false, 0x30: true} {
		m := newFake()
		s := fakeSessions(t, m, 2)
		m.answers[fnCloseSession] = answer
		require.Equal(t, reported, failedWith(s.close(), answer))
	}
}

// TestSessions_UnclosedIsTriedAgainByReplace: a session that did not close
// when it was replaced is reported, given to no call, and closed when the next
// one is replaced.
func TestSessions_UnclosedIsTriedAgainByReplace(t *testing.T) {
	m := newFake()
	s := fakeSessions(t, m, 1)
	failure := errors.New("the call failed")
	var used []ulong
	call := func(err error) error {
		return s.use(context.Background(), func(session ulong) error {
			used = append(used, session)
			return err
		})
	}
	m.once[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
	err := call(failure)
	require.ErrorIs(t, err, failure)
	require.True(t, failedWith(err, 0x30), "%v", err)
	require.Contains(t, m.sessions, used[0])

	require.NoError(t, call(nil))
	require.NotEqual(t, used[0], used[1], "a call was given the session that is to be closed")
	err = call(failure)
	require.ErrorIs(t, err, failure)
	require.False(t, failedWith(err, 0x30), "%v", err)
	require.NotContains(t, m.sessions, used[0], "the session was not tried again")
	require.Len(t, m.sessions, 1)
	require.NoError(t, s.close())
	require.Empty(t, m.sessions)
}

// TestSessions_UnclosedByReplaceIsTriedAgainByClose: close closes also the
// session that did not close when it was replaced.
func TestSessions_UnclosedByReplaceIsTriedAgainByClose(t *testing.T) {
	m := newFake()
	s := fakeSessions(t, m, 1)
	m.once[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
	require.Error(t, s.use(context.Background(), func(ulong) error { return errors.New("the call failed") }))
	require.Len(t, m.sessions, 2)
	require.NoError(t, s.close())
	require.Empty(t, m.sessions)
}

// TestSessions_UnclosedAtTheLimitIsTriedAgain: where the session that did not
// close takes the last one the token allows, the next call tries that close
// again and works. A close that keeps failing is reported by each call.
func TestSessions_UnclosedAtTheLimitIsTriedAgain(t *testing.T) {
	m := newFake()
	m.tokens[0].info.maxSessionCount = 1
	s := fakeSessions(t, m, 1)
	failure := errors.New("the call failed")
	var used []ulong
	call := func(err error) error {
		return s.use(context.Background(), func(session ulong) error {
			used = append(used, session)
			return err
		})
	}
	m.once[fnCloseSession] = 0x30 // CKR_DEVICE_ERROR
	err := call(failure)
	require.ErrorIs(t, err, failure)
	require.True(t, failedWith(err, 0x30), "%v", err)
	require.NoError(t, call(nil))
	require.Len(t, used, 2)
	require.NotContains(t, m.sessions, used[0])
	require.Contains(t, m.sessions, used[1])

	m.answers[fnCloseSession] = 0x30
	require.ErrorIs(t, call(failure), failure)
	for range 2 {
		err = call(nil)
		require.True(t, failedWith(err, ckrSessionCount), "%v", err)
		require.ErrorContains(t, err, (&TokenError{Function: "C_CloseSession", Value: 0x30}).Error())
	}
	require.Len(t, used, 3, "a call ran without a session")

	delete(m.answers, fnCloseSession)
	require.NoError(t, call(nil))
	require.NotContains(t, m.sessions, used[2])
	require.NoError(t, s.close())
	require.Empty(t, m.sessions)
}
