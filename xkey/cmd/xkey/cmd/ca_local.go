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

package cmd

import (
	"context"
	"errors"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// ErrCALocalOpenFailed is returned when the local trusted-CA store cannot be opened.
var ErrCALocalOpenFailed = errors.New("ca: opening the local CA store failed")

// openLocalCA opens the embedded trusted-CA store rooted at dir.
func openLocalCA(_ context.Context, _ string) (transport.Client, func() error, error) {
	return nil, nil, ErrCALocalOpenFailed
}

// caLocalMode reports whether the CA commands use the local store.
func caLocalMode(_ *cobra.Command) bool {
	return false
}
