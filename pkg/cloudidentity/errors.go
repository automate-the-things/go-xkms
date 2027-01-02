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

package cloudidentity

import (
	"errors"
	"fmt"
)

var (
	// ErrAuthentication matches every *AuthError.
	ErrAuthentication = errors.New("cloudidentity: authentication refused")

	// ErrNoSource reports that no credential source is configured. There is
	// no fallback to a provider's default credentials.
	ErrNoSource = errors.New("cloudidentity: no credential source")

	// errNoCredential reports a source that returned neither a credential nor
	// an error.
	errNoCredential = errors.New("cloudidentity: the source returned no credential")

	// errExpired reports a credential that had expired when the source
	// returned it, or that expired before it reached the caller.
	errExpired = errors.New("cloudidentity: the credential has expired")
)

// AuthError reports that a provider refused to authenticate a cloud account.
type AuthError struct {
	// Provider is the provider that refused.
	Provider Provider

	// Account is the cloud account that was refused.
	Account string

	// Err is the cause. Error does not print it and the JSON encoding leaves
	// it out: a provider's response can repeat what was presented to it.
	Err error `json:"-"`
}

// Error names the provider and the account, and leaves the cause to Unwrap.
func (e *AuthError) Error() string {
	return fmt.Sprintf("cloudidentity: %s refused to authenticate account %q", e.Provider, e.Account)
}

// Unwrap returns the cause.
func (e *AuthError) Unwrap() error { return e.Err }

// Is reports whether target is ErrAuthentication.
func (e *AuthError) Is(target error) bool { return target == ErrAuthentication }
