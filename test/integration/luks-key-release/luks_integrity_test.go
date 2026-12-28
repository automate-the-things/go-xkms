//go:build integration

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

package luksrelease_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/loop"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/jeremyhahn/go-xkms/pkg/luks"
)

// requireRoot skips the test when it does not run as root: the loop device
// and the dm-crypt and dm-integrity mappings all need it.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("integration test requires root (loop device, dm-crypt, dm-integrity)")
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

// newBlockVolume returns the volume of a new image of size bytes behind a
// loop device: go-luks2 writes the tags of an authenticated volume through
// device-mapper, which maps block devices only.
// attachLoop attaches path to a free loop device. A container's /dev has only
// the loop nodes the host had when the container started, so the node of a
// device the kernel made since is created here; on a host it exists already.
func attachLoop(t *testing.T, path string) *loop.Device {
	t.Helper()
	const loopMajor = 7
	ctl, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	require.NoError(t, err)
	defer func() { _ = ctl.Close() }()
	minor, err := unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE)
	require.NoError(t, err)
	err = unix.Mknod(fmt.Sprintf("/dev/loop%d", minor), unix.S_IFBLK|0o660,
		int(unix.Mkdev(loopMajor, uint32(minor))))
	if !errors.Is(err, unix.EEXIST) {
		require.NoError(t, err)
	}
	dev, err := loop.Attach(context.Background(), path)
	require.NoError(t, err)
	return dev
}

func newBlockVolume(t *testing.T, size int64) *luks2.Volume {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "node-volume.img")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Truncate(path, size))
	dev := attachLoop(t, path)
	t.Cleanup(func() {
		_, err := dev.Detach(context.Background())
		assert.NoError(t, err)
	})
	v, err := luks2.Open(ctx, dev.Path())
	require.NoError(t, err)
	t.Cleanup(func() { _ = v.Close() })
	return v
}

// writeAt writes b to the device at path and waits until it is on it.
func writeAt(t *testing.T, path string, b []byte, offset int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	_, err = f.WriteAt(b, offset)
	require.NoError(t, err)
	require.NoError(t, f.Sync())
}

// TestLUKSKeyReleaseIntegrityDetectsModifiedBlock formats a volume with each
// integrity mode, fills its mapping, changes the middle of the data area
// behind the mapping and reads it again. The authenticated modes fail the
// read; "none" returns other bytes and no error, which is what the modes
// are for.
func TestLUKSKeyReleaseIntegrityDetectsModifiedBlock(t *testing.T) {
	requireRoot(t)

	const (
		imageSize = 48 << 20
		tampered  = 1 << 20
		block     = 4096
	)
	modes := []string{luks.IntegrityNone, luks.IntegrityHMACSHA256, luks.IntegrityHMACSHA512}
	if !fips140.Enabled() {
		modes = append(modes, luks.IntegrityAEAD)
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			svc := newKeyService(t, "volume-v1")
			recipient, pub := newNode(t)
			release := svc.node(appraisal{verified: true, spki: pub})
			v := newBlockVolume(t, imageSize)
			p, err := luks.NewReleaseProvider("volume-v1", policy, release, recipient)
			require.NoError(t, err)
			enr, err := luks.FormatWithRelease(ctx, v, p,
				luks.VolumeParams{KDF: kdf(), Integrity: mode}, luks.VolumePolicy{})
			require.NoError(t, err)
			h, err := v.Header(ctx)
			require.NoError(t, err)
			assert.JSONEq(t, `"`+mode+`"`, string(h.Tokens()[enr.Token].Members["integrity"]))

			name := "xkms-it-" + hex.EncodeToString(randomBytes(t, 8))
			t.Cleanup(func() {
				if _, err := dmcrypt.Lookup(context.Background(), name); err == nil {
					assert.NoError(t, dmcrypt.Deactivate(context.Background(), name))
				}
			})
			m, err := luks.ActivateWithRelease(ctx, v, release, recipient, name)
			require.NoError(t, err)
			f, err := os.Open(m.Path())
			require.NoError(t, err)
			size, err := f.Seek(0, io.SeekEnd)
			require.NoError(t, err)
			require.NoError(t, f.Close())
			want := randomBytes(t, int(size))
			writeAt(t, m.Path(), want, 0)
			require.NoError(t, dmcrypt.Deactivate(ctx, name))

			// Untouched, the volume reads back what was written.
			m, err = luks.ActivateWithRelease(ctx, v, release, recipient, name)
			require.NoError(t, err)
			got, err := os.ReadFile(m.Path())
			require.NoError(t, err)
			require.True(t, bytes.Equal(want, got), "the volume keeps its data")
			require.NoError(t, dmcrypt.Deactivate(ctx, name))

			// The range is wide enough to hold data or tags wherever
			// dm-integrity places them, and lies past its journal.
			start := h.Segments()[0].Offset
			middle := (start + (imageSize-start)/2) / block * block
			writeAt(t, v.Path(), randomBytes(t, tampered), middle)

			m, err = luks.ActivateWithRelease(ctx, v, release, recipient, name)
			require.NoError(t, err, "the header is unchanged")
			f, err = os.Open(m.Path())
			require.NoError(t, err)
			defer func() { _ = f.Close() }()
			first := make([]byte, block)
			_, err = io.ReadFull(f, first)
			require.NoError(t, err)
			assert.Equal(t, want[:block], first, "a block that was not modified reads")
			_, err = f.Seek(0, io.SeekStart)
			require.NoError(t, err)
			got, err = io.ReadAll(f)
			require.NoError(t, f.Close())
			if mode == luks.IntegrityNone {
				require.NoError(t, err)
				assert.False(t, bytes.Equal(want, got), "a modified block reads as other bytes")
			} else {
				require.ErrorIs(t, err, syscall.EIO)
			}
			require.NoError(t, dmcrypt.Deactivate(ctx, name))
		})
	}
}
