// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package tpm2

import (
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSession is a session with a handle and nothing else.
type fakeSession struct {
	tpm2.Session
	handle tpm2.TPMHandle
}

func (s fakeSession) Handle() tpm2.TPMHandle { return s.handle }

// startFake returns a start function for handOut and the number of flushes of
// the session, each of which returns err.
func startFake(handle tpm2.TPMHandle, err error) (func() (tpm2.Session, func() error, error), *int) {
	flushes := new(int)
	return func() (tpm2.Session, func() error, error) {
		return fakeSession{handle: handle}, func() error { *flushes++; return err }, nil
	}, flushes
}

const fakeSessionHandle = tpm2.TPMHandle(0x02000000)

// TestHandOut_ForgetsAFlushedSession: the record holds the sessions that are
// loaded and no others.
func TestHandOut_ForgetsAFlushedSession(t *testing.T) {
	tpm := bareTPM(fullProfileDevice())
	for range 10 {
		start, flushes := startFake(fakeSessionHandle, nil)
		_, closer, err := tpm.handOut(start)
		require.NoError(t, err)
		assert.Len(t, tpm.handedOut, 1)
		assert.NoError(t, closer())
		assert.NoError(t, closer())
		assert.Equal(t, 1, *flushes)
		assert.Empty(t, tpm.handedOut)
	}

	start, _ := startFake(tpm2.TPMRSPW, nil)
	_, _, err := tpm.handOut(start)
	require.NoError(t, err)
	assert.Empty(t, tpm.handedOut, "a password takes no slot")
}

// TestHandOut_ReturnsAFailedFlushOnce: a flush that failed in Close is the
// answer of the caller's closer, once.
func TestHandOut_ReturnsAFailedFlushOnce(t *testing.T) {
	refused := errors.New("refused")
	tpm := bareTPM(fullProfileDevice())
	start, flushes := startFake(fakeSessionHandle, refused)
	_, closer, err := tpm.handOut(start)
	require.NoError(t, err)

	require.NoError(t, tpm.Close())

	assert.ErrorIs(t, closer(), refused)
	assert.NoError(t, closer())
	assert.Equal(t, 1, *flushes)
}

// TestHandOut_SessionOutlivesItsOwnTransportReinstalled: a session stays usable
// when Open puts the same transport back.
func TestHandOut_SessionOutlivesItsOwnTransportReinstalled(t *testing.T) {
	tpm := bareTPM(fullProfileDevice())
	start, flushes := startFake(fakeSessionHandle, nil)
	_, closer, err := tpm.handOut(start)
	require.NoError(t, err)

	require.NoError(t, tpm.installTransport(tpm.transport, nil, nil, nil))

	assert.Zero(t, *flushes)
	assert.NoError(t, closer())
	assert.Equal(t, 1, *flushes)
}
