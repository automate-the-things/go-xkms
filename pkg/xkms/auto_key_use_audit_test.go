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

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

// withoutDefaultKeyUseAudit clears the TestMain default sink for one test so
// it sees what a host binary (no TestMain) sees.
func withoutDefaultKeyUseAudit(t *testing.T) {
	t.Helper()
	SetDefaultKeyUseAuditLogger(nil)
	t.Cleanup(func() { SetDefaultKeyUseAuditLogger(audittest.Discard{}) })
}

// TestAutoInitialize_NoKeyUseAuditFailsClosed pins that an AutoInitialize
// host that names no key-use audit sink gets none: the library never swaps
// in a private sink the host cannot read, so each key use fails closed with
// ErrKeyUseAuditNotConfigured until the host wires its own.
func TestAutoInitialize_NoKeyUseAuditFailsClosed(t *testing.T) {
	withoutDefaultKeyUseAudit(t)
	Reset()
	t.Cleanup(func() { Reset() })

	require.NoError(t, AutoInitialize(&AutoConfig{}))
	svc, err := Get()
	require.NoError(t, err)

	genKey(t, svc, "", "signer", "ecdsa", 0)
	resp, err := svc.Sign(context.Background(), &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("data")})
	assert.ErrorIs(t, err, ErrKeyUseAuditNotConfigured)
	assert.Nil(t, resp, "no signature without an audit sink")
}

// TestAutoInitialize_KeyUseAuditSinkReceivesEvents pins that a sink named in
// AutoConfig receives the key-use decisions.
func TestAutoInitialize_KeyUseAuditSinkReceivesEvents(t *testing.T) {
	withoutDefaultKeyUseAudit(t)
	Reset()
	t.Cleanup(func() { Reset() })

	rec := &audittest.Recorder{}
	require.NoError(t, AutoInitialize(&AutoConfig{KeyUseAudit: rec}))
	svc, err := Get()
	require.NoError(t, err)

	genKey(t, svc, "", "signer", "ecdsa", 0)
	sign(t, svc, "signer", []byte("data"))
	assert.NotEmpty(t, keyUseEvents(rec, "signer"))
}

// TestAutoInitialize_RepeatedCallKeepsFirstSink pins that the sink is
// installed in the same one-time construction as the backends: a second
// AutoInitialize with another sink neither redirects nor duplicates the
// running service's key-use audit trail.
func TestAutoInitialize_RepeatedCallKeepsFirstSink(t *testing.T) {
	withoutDefaultKeyUseAudit(t)
	Reset()
	t.Cleanup(func() { Reset() })

	first := &audittest.Recorder{}
	second := &audittest.Recorder{}
	require.NoError(t, AutoInitialize(&AutoConfig{KeyUseAudit: first}))
	require.NoError(t, AutoInitialize(&AutoConfig{KeyUseAudit: second}))
	svc, err := Get()
	require.NoError(t, err)

	genKey(t, svc, "", "signer", "ecdsa", 0)
	sign(t, svc, "signer", []byte("data"))
	assert.Len(t, keyUseEvents(first, "signer"), 1, "the first construction's sink keeps the trail")
	assert.Empty(t, keyUseEvents(second, "signer"), "a repeated call does not redirect the sink")
}
