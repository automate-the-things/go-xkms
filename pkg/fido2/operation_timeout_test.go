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

package fido2_test

import (
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/fido2"
	webauthnclient "github.com/jeremyhahn/go-xkms/pkg/webauthn/client"
)

// silentHID is an authenticator that accepts every packet and never answers.
type silentHID struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newSilentHID() *silentHID { return &silentHID{closed: make(chan struct{})} }

func (d *silentHID) Write(p []byte) (int, error) { return len(p), nil }

func (d *silentHID) Read([]byte) (int, error) {
	<-d.closed
	return 0, io.EOF
}

func (d *silentHID) Close() error {
	d.closeOnce.Do(func() { close(d.closed) })
	return nil
}

func (d *silentHID) Path() string         { return "silent-hid" }
func (d *silentHID) ProductID() uint16    { return 1 }
func (d *silentHID) VendorID() uint16     { return 1 }
func (d *silentHID) Product() string      { return "silent" }
func (d *silentHID) Manufacturer() string { return "go-xkms" }
func (d *silentHID) SerialNumber() string { return "0" }

// silentEnumerator finds one silentHID and opens a fresh handle to it.
type silentEnumerator struct{}

func (silentEnumerator) Enumerate(_, _ uint16) ([]fido2.HIDDevice, error) {
	return []fido2.HIDDevice{newSilentHID()}, nil
}

func (silentEnumerator) Open(string) (fido2.HIDDevice, error) { return newSilentHID(), nil }

// TestConfigTimeout_BoundsTheWaitForASilentKey proves Config.Timeout decides
// how long both ceremonies wait for a key that never answers. The clock is
// synctest's, so the waits are exact and take no real time.
func TestConfigTimeout_BoundsTheWaitForASilentKey(t *testing.T) {
	const origin = "https://kms.example.com"
	ceremonies := map[string]func(*testing.T, *webauthnclient.HardwareAdapter) error{
		"registration": func(t *testing.T, a *webauthnclient.HardwareAdapter) error {
			_, err := a.MakeCredential(t.Context(), &webauthnclient.CeremonyOptions{
				Origin: origin,
				OptionsJSON: []byte(`{"publicKey":{"challenge":"Y2hhbGxlbmdl","rp":{"id":"kms.example.com","name":"kms"},` +
					`"user":{"id":"dXNlcg","name":"alice","displayName":"Alice"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}`),
			})
			return err
		},
		"assertion": func(t *testing.T, a *webauthnclient.HardwareAdapter) error {
			_, err := a.GetAssertion(t.Context(), &webauthnclient.CeremonyOptions{
				Origin:      origin,
				OptionsJSON: []byte(`{"publicKey":{"challenge":"Y2hhbGxlbmdl","rpId":"kms.example.com"}}`),
			})
			return err
		},
	}
	for name, ceremony := range ceremonies {
		for _, timeout := range []time.Duration{50 * time.Millisecond, 700 * time.Millisecond} {
			t.Run(name+"/"+timeout.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cfg := fido2.DefaultConfig
					cfg.Timeout = timeout
					adapter, err := webauthnclient.NewHardwareAdapter(&cfg, silentEnumerator{})
					require.NoError(t, err)
					defer func() { assert.NoError(t, adapter.Close()) }()

					start := time.Now()
					err = ceremony(t, adapter)

					require.ErrorIs(t, err, fido2.ErrOperationTimeout)
					assert.Equal(t, timeout, time.Since(start))
				})
			})
		}
	}
}
