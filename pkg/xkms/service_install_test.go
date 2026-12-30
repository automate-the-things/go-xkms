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
	"errors"
	"testing"
)

// TestInstall_OnlyWhenNoneIsInstalled proves Install puts a service a module
// built itself into the process-wide slot only when the slot is empty: a
// second module's Install, and a later Initialize, leave the first one there,
// and once the first is released the slot takes another.
func TestInstall_OnlyWhenNoneIsInstalled(t *testing.T) {
	Reset()
	t.Cleanup(Reset)

	build := func(name string) *XKMSService {
		t.Helper()
		svc, err := NewService(&ServiceConfig{
			Backends:       map[string]Backend{"software": newMockKeyStore(name)},
			DefaultBackend: "software",
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		return svc
	}
	first, second := build("first"), build("second")

	if Install(nil) {
		t.Fatal("Install(nil) reported it installed a service")
	}
	if _, err := Get(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Get after Install(nil) = %v, want ErrNotInitialized", err)
	}
	if !Install(first) {
		t.Fatal("Install into an empty slot reported it did not install")
	}
	if Install(second) {
		t.Fatal("Install over an installed service reported it installed")
	}
	if got, err := Get(); err != nil || got != first {
		t.Fatalf("Get = %p, %v; want the first service %p", got, err, first)
	}

	// Initialize after an Install must not replace the installed service.
	if err := Initialize(&ServiceConfig{
		Backends:       map[string]Backend{"software": newMockKeyStore("third")},
		DefaultBackend: "software",
	}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if got, err := Get(); err != nil || got != first {
		t.Fatalf("Get after Initialize = %p, %v; want the installed service %p", got, err, first)
	}

	Release(first)
	if _, err := Get(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Get after Release = %v, want ErrNotInitialized", err)
	}
	if !Install(second) {
		t.Fatal("Install after the first was released reported it did not install")
	}
	if got, err := Get(); err != nil || got != second {
		t.Fatalf("Get = %p, %v; want the second service %p", got, err, second)
	}
}
