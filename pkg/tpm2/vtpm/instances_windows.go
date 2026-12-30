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

//go:build windows

package vtpm

import (
	"os"
	"syscall"
)

// checkRunAs refuses a named instance: this platform cannot run a process
// as another user.
func (m *Manager) checkRunAs(*instance) error {
	return ErrRunAsUnsupported
}

// unreserve has nothing to undo: checkRunAs reserves nothing here.
func (m *Manager) unreserve(*instance) error { return nil }

// prepareRunAs refuses a named instance: this platform cannot run a process
// as another user.
func (m *Manager) prepareRunAs(*instance) error {
	return ErrRunAsUnsupported
}

// parkState refuses: this platform runs no named instance.
func (m *Manager) parkState(*instance) error {
	return ErrRunAsUnsupported
}

// handState refuses: this platform runs no named instance.
func (m *Manager) handState(*instance) error {
	return ErrRunAsUnsupported
}

// openStateDir refuses: this platform runs no named instance.
func openStateDir(string) (*os.File, error) {
	return nil, ErrRunAsUnsupported
}

// dirOwner refuses: this platform has no numeric owner to bind a name to.
func dirOwner(string) (int, error) {
	return 0, ErrRunAsUnsupported
}

// runAsAttr has no user to switch to on this platform.
func runAsAttr(*Credential) *syscall.SysProcAttr {
	return nil
}

// openNoFollow refuses: named instances, whose state is digested, do not run
// on this platform.
func openNoFollow(string) (*os.File, error) {
	return nil, ErrRunAsUnsupported
}

// singleLink reports true: named instances, whose state is digested, do not
// run on this platform.
func singleLink(os.FileInfo) bool {
	return true
}
