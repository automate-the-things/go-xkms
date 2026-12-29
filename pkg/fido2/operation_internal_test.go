// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package fido2

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
)

// writeHID is a HID device of which only Write is used.
type writeHID struct {
	HIDDevice
	write func([]byte) (int, error)
}

func (d writeHID) Write(p []byte) (int, error) { return d.write(p) }

// checkedContext lets a test act while a writer checks whether ctx has ended.
type checkedContext struct {
	context.Context
	err func() error
}

func (c checkedContext) Err() error { return c.err() }

// TestWriter_GivenUpBeforeTheLastPacket proves a caller that gives the command
// up while the writer is between its last check of the deadline and the last
// write knows what becomes of that packet: it never goes out.
func TestWriter_GivenUpBeforeTheLastPacket(t *testing.T) {
	for name, check := range map[string]error{
		"deadline seen by the writer":     context.DeadlineExceeded,
		"deadline not seen by the writer": nil,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var written []byte
				d := &CTAPHIDDevice{device: writeHID{write: func(p []byte) (int, error) {
					written = append(written, p[0])
					return len(p), nil
				}}}
				checks, atLast, goOn := 0, make(chan struct{}), make(chan struct{})
				ctx := checkedContext{context.Background(), func() error {
					if checks++; checks < 2 {
						return nil
					}
					close(atLast)
					<-goOn
					return check
				}}

				w := d.startWriter(ctx, [][]byte{{1}, {2}}, []byte{3})
				<-atLast
				skipped := w.takeLast()
				d.abandon(w)
				close(goOn)
				<-w.ended

				assert.True(t, skipped, "the caller was first")
				assert.Equal(t, []byte{1}, written, "neither the last packet nor a cancel for it goes out")
			})
		})
	}
}
