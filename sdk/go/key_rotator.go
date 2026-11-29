package xkms

import (
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// KeyRotator rotates the keys whose rotation policy sets AutoRotate when the
// host calls its Tick method; it runs no goroutine of its own.
type KeyRotator = pkgxkms.KeyRotator

// KeyRotationTick is the outcome of one KeyRotator.Tick.
type KeyRotationTick = pkgxkms.KeyRotationTick

// KeyRotatorResult is one key's outcome within a KeyRotationTick.
type KeyRotatorResult = pkgxkms.KeyRotatorResult

// NewKeyRotator returns a KeyRotator over an XKMSService's key policy store.
var NewKeyRotator = pkgxkms.NewKeyRotator

// SkipReasonRotationClaimed says another tick claimed the key's rotation.
const SkipReasonRotationClaimed = pkgxkms.SkipReasonRotationClaimed
