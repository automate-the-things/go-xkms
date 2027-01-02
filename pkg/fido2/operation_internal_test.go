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
	"bytes"
	"context"
	"errors"
	"log"
	"runtime/pprof"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// TestSendCancel_SharesTheDeadline proves a cancel that stalls gets what is left
// of the time after the timeout, not a cancelWait of its own.
func TestSendCancel_SharesTheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		d := &CTAPHIDDevice{
			device: writeHID{write: func(p []byte) (int, error) {
				<-release
				return len(p), nil
			}},
			closeBy: time.Now().Add(cancelWait),
		}
		time.Sleep(cancelWait * 3 / 4)

		d.sendCancel(d.createPackets(1, CTAPHID_CANCEL, nil)[0])

		assert.Zero(t, time.Since(d.closeBy), "sendCancel must return at the shared deadline")
		assert.Equal(t, errChannelInUse, d.retired)
		assert.True(t, d.writeStalled())
		close(release)
		<-d.writing
	})
}

// closeHID is a HID device of which only Close is used.
type closeHID struct {
	HIDDevice
	close func() error
}

func (d closeHID) Close() error { return d.close() }

// closeGoroutines counts the goroutines that the close of a device has started.
func closeGoroutines(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&stacks, 2))
	return strings.Count(stacks.String(), "created by github.com/jeremyhahn/go-xkms/pkg/fido2.(*CTAPHIDDevice)")
}

// TestCloseDevice_LateErrorIsReportedOnce proves the error of a close reaches
// the caller that gives up when the close ended first, and the log, once, when
// callers gave up first. A caller that gives up leaves no goroutine behind.
func TestCloseDevice_LateErrorIsReportedOnce(t *testing.T) {
	for name, endsFirst := range map[string]bool{
		"the close ends before the caller gives up": true,
		"the close ends after callers gave up":      false,
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			old := log.Writer()
			log.SetOutput(&logged)
			defer log.SetOutput(old)

			synctest.Test(t, func(t *testing.T) {
				before := closeGoroutines(t)
				release := make(chan struct{})
				d := &CTAPHIDDevice{device: closeHID{close: func() error {
					<-release
					return errors.New("raw close failed")
				}}}
				if endsFirst {
					d.startClose(false)
					close(release)
					synctest.Wait()
					// The caller's time is up before it has seen the close end.
					assert.ErrorContains(t, d.giveUpClose(), "raw close failed")
					synctest.Wait()
					assert.Empty(t, logged.String(), "the caller has the error")
					return
				}
				assert.Equal(t, errCloseStalled, d.closeDevice(false))
				assert.Equal(t, errCloseStalled, d.closeDevice(false))
				synctest.Wait()
				assert.Equal(t, before+1, closeGoroutines(t), "only the close itself still runs")
				close(release)
				synctest.Wait()
				assert.Equal(t, 1, strings.Count(logged.String(), "raw close failed"))
				assert.ErrorContains(t, d.closeDevice(false), "raw close failed")
				assert.Equal(t, 1, strings.Count(logged.String(), "raw close failed"))
			})
		})
	}
}

// TestCloseDevice_ErrorAtTheDeadline proves a close that ends with the deadline
// has its error returned or logged, never neither and never both.
func TestCloseDevice_ErrorAtTheDeadline(t *testing.T) {
	var logged bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(old)

	for range 200 {
		logged.Reset()
		synctest.Test(t, func(t *testing.T) {
			raw := errors.New("raw close failed")
			d := &CTAPHIDDevice{device: closeHID{close: func() error {
				time.Sleep(cancelWait)
				return raw
			}}}
			reports := 0
			if errors.Is(d.closeDevice(false), raw) {
				reports++
			}
			synctest.Wait()
			assert.Equal(t, 1, reports+strings.Count(logged.String(), raw.Error()))
		})
	}
}
