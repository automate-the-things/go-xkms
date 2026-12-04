// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package auth

// AccountNotPendingError exposes go-qrdb's not-pending refusal to the auth_test package.
type AccountNotPendingError = accountNotPendingError

// ErrActivationUnsupported exposes go-qrdb's unsupported-activation refusal to the auth_test package.
var ErrActivationUnsupported = errActivationUnsupported
