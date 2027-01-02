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

package luks

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Enroll adds the released credential to a volume a passphrase already
// opens: both open the same volume afterwards, each through its own keyslot.
func TestEnrollOnPassphraseVolume(t *testing.T) {
	ctx := context.Background()
	svc := newKRService(t)
	svc.addKey("vol-key-1")
	node := newKRNode(t, true)
	v := krVolume(t)

	pass, err := enclave.NewMemory([]byte("existing volume passphrase"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = pass.Destroy() })
	require.NoError(t, v.Format(ctx, pass, luks2.FormatParams{KDF: krKDF()}))
	before, err := v.Header(ctx)
	require.NoError(t, err)
	require.Len(t, before.Keyslots(), 1)
	require.Empty(t, before.Tokens())

	key, err := v.Unlock(ctx, pass)
	require.NoError(t, err)
	passSlot := key.Keyslot()
	enr, err := Enroll(ctx, v, key, krProvider(t, svc, node, "vol-key-1"), krKDF())
	key.Destroy()
	require.NoError(t, err)
	assert.Equal(t, 1, svc.callCount(), "enrolling releases the credential once")
	assert.NotEqual(t, passSlot, enr.Keyslot.ID, "the released credential has a keyslot of its own")

	after, err := v.Header(ctx)
	require.NoError(t, err)
	assert.Len(t, after.Keyslots(), 2, "the passphrase keyslot stays")
	assert.Equal(t, before.Segments(), after.Segments(), "the data segment is unchanged")
	tok, ok := after.Tokens()[enr.Token]
	require.True(t, ok)
	assert.Equal(t, TokenTypeKeyRelease, tok.Type)
	assert.Equal(t, []int{enr.Keyslot.ID}, tok.Keyslots)
	assert.JSONEq(t, `"vol-key-1"`, string(tok.Members["key_id"]))
	assert.JSONEq(t, `"`+krPolicy+`"`, string(tok.Members["release_policy"]))

	released, err := UnlockWithRelease(ctx, v, svc.releaseFor(node.appraisal), node.recipient)
	require.NoError(t, err)
	assert.Equal(t, enr.Keyslot.ID, released.Keyslot())
	released.Destroy()

	again, err := v.Unlock(ctx, pass)
	require.NoError(t, err, "the passphrase still opens the volume")
	assert.Equal(t, passSlot, again.Keyslot())
	again.Destroy()
}
