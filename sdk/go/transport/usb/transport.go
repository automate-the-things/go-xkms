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

// Package usb provides a thin re-export wrapper around the canonical
// implementation in pkg/api/transport/usb, preserving backward compatibility
// for SDK consumers.
package usb

import (
	pkgusb "github.com/jeremyhahn/go-xkms/pkg/api/transport/usb"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// Error sentinel re-exports.
var (
	ErrNotConnected       = pkgusb.ErrNotConnected
	ErrNotSupported       = pkgusb.ErrNotSupported
	ErrStreamNotSupported = pkgusb.ErrStreamNotSupported
	ErrNoiseNotConfigured = pkgusb.ErrNoiseNotConfigured
	ErrRequestFailed      = pkgusb.ErrRequestFailed

	// ErrDirtyState is returned by Connect when the transport still holds
	// session state from a previous connection. It replaced the narrower
	// already-connected check in v0.7.6-alpha, because Request clears the
	// connected flag on a send failure while leaving the session and the
	// protected local key live — so "not connected" was not the same as
	// "safe to connect".
	//
	// SDK consumers matching on the reason Connect refused need this
	// sentinel; without it they can see the error and not identify it.
	ErrDirtyState = pkgusb.ErrDirtyState
)

// VaultError is a phone's password-vault refusal as the transport returns
// it: match it with errors.As to read the phone's code and message. It also
// matches ErrRequestFailed, the pairingproto sentinel of its code and the
// vault's typed error.
type VaultError = pkgusb.VaultError

// Password-vault error codes, -32044 down: the JSON-RPC codes a phone
// answers a vault refusal with, the Code of a VaultError.
const (
	ErrorCodeVaultNotInitialized       = pairingproto.ErrorCodeVaultNotInitialized
	ErrorCodeVaultCredentialRejected   = pairingproto.ErrorCodeVaultCredentialRejected
	ErrorCodeVaultInvalidCredential    = pairingproto.ErrorCodeVaultInvalidCredential
	ErrorCodeVaultFactorNotFound       = pairingproto.ErrorCodeVaultFactorNotFound
	ErrorCodeVaultLastFactor           = pairingproto.ErrorCodeVaultLastFactor
	ErrorCodeVaultRecoveryFactor       = pairingproto.ErrorCodeVaultRecoveryFactor
	ErrorCodeVaultPasskeyExists        = pairingproto.ErrorCodeVaultPasskeyExists
	ErrorCodeVaultKeyExists            = pairingproto.ErrorCodeVaultKeyExists
	ErrorCodeVaultRelyingPartyMismatch = pairingproto.ErrorCodeVaultRelyingPartyMismatch
	ErrorCodeVaultPasskeyUnavailable   = pairingproto.ErrorCodeVaultPasskeyUnavailable
	ErrorCodeVaultLocked               = pairingproto.ErrorCodeVaultLocked
)

// Password-vault refusal sentinels, one per vault error code: a VaultError
// matches the sentinel of its code with errors.Is.
var (
	ErrVaultNotInitialized       = pairingproto.ErrVaultNotInitialized
	ErrVaultCredentialRejected   = pairingproto.ErrVaultCredentialRejected
	ErrVaultInvalidCredential    = pairingproto.ErrVaultInvalidCredential
	ErrVaultFactorNotFound       = pairingproto.ErrVaultFactorNotFound
	ErrVaultLastFactor           = pairingproto.ErrVaultLastFactor
	ErrVaultRecoveryFactor       = pairingproto.ErrVaultRecoveryFactor
	ErrVaultPasskeyExists        = pairingproto.ErrVaultPasskeyExists
	ErrVaultKeyExists            = pairingproto.ErrVaultKeyExists
	ErrVaultRelyingPartyMismatch = pairingproto.ErrVaultRelyingPartyMismatch
	ErrVaultPasskeyUnavailable   = pairingproto.ErrVaultPasskeyUnavailable
	ErrVaultLocked               = pairingproto.ErrVaultLocked

	// VaultErrorCode encodes a refusal of the vault the phone embeds (its
	// pkg/staticpw typed error, or a vault sentinel) to its vault error code.
	VaultErrorCode = pairingproto.VaultErrorCode
)

// Transport is an alias for the canonical USB transport implementation.
type Transport = pkgusb.Transport

// NoiseConfig is an alias for the canonical pairing key material type. It must
// be attached with Transport.WithNoiseConfig before connecting; the phone's USB
// responder speaks Noise XX and rejects a plaintext channel.
type NoiseConfig = pkgusb.NoiseConfig

// New creates a new USB transport with the given options.
func New(opts ...transport.Option) (*Transport, error) {
	return pkgusb.New(opts...)
}

// NewWithConfig creates a new USB transport with the given configuration.
func NewWithConfig(cfg *transport.Config) (*Transport, error) {
	return pkgusb.NewWithConfig(cfg)
}
