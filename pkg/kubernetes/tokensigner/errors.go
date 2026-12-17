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

//go:build kubernetes

package tokensigner

import (
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	// ErrConfigRequired is returned by New without a configuration.
	ErrConfigRequired = errors.New("tokensigner: configuration is required")

	// ErrClientRequired is returned by New without a key-service client.
	ErrClientRequired = errors.New("tokensigner: key-service client is required")

	// ErrKeyIDRequired is returned by New without the name of the signing key.
	ErrKeyIDRequired = errors.New("tokensigner: key name is required")

	// ErrBackendRequired is returned by New when Config.Backend is empty and
	// the key service does not resolve its default backend through the
	// client's transport.
	ErrBackendRequired = errors.New("tokensigner: key service backend is required")

	// ErrMaxTokenLifetime is returned by New when the maximum token lifetime
	// is not a whole number of seconds of at least MinTokenLifetime.
	ErrMaxTokenLifetime = errors.New("tokensigner: maximum token lifetime out of bounds")

	// ErrAlgorithmUnsupported is returned when the key signs with an
	// algorithm the API server does not accept for service-account tokens.
	ErrAlgorithmUnsupported = errors.New("tokensigner: key algorithm is not accepted by the API server")

	// ErrAlgorithmNotAllowed is returned by Sign when the operator or tenant
	// cryptographic agility policy does not allow the current version's
	// algorithm for service-account tokens.
	ErrAlgorithmNotAllowed = errors.New("tokensigner: the algorithm policy does not allow the key's algorithm for service-account tokens")

	// ErrNoCurrentVersion is returned when the key's current version is not
	// enabled, so no version may sign.
	ErrNoCurrentVersion = errors.New("tokensigner: the key has no enabled current version")

	// ErrClaimsInvalid is returned by Sign for claims that are not a
	// non-empty base64url segment without padding.
	ErrClaimsInvalid = errors.New("tokensigner: claims must be a non-empty unpadded base64url segment")

	// ErrKeyRotating is returned by Sign when the key rotated between the
	// header and the signature on every attempt.
	ErrKeyRotating = errors.New("tokensigner: the key rotated during every signing attempt")

	// ErrSigningVersionUnreported is returned by Sign when the key service
	// does not report which version signed: the header could name the
	// wrong key.
	ErrSigningVersionUnreported = errors.New("tokensigner: the key service did not report the signing version")

	// ErrKeyCannotSign is returned by New when the key service refuses to
	// sign with the current version: the key's usage is not signing (an
	// AWS ENCRYPT_DECRYPT RSA key, for example).
	ErrKeyCannotSign = errors.New("tokensigner: the key service does not sign with the key")

	// ErrSignatureMismatch is returned when a signature from the key service
	// does not verify, as the header's algorithm, under the public key read
	// with the version: the key was replaced under the same name and
	// version, or it signs with a scheme its listing does not show.
	ErrSignatureMismatch = errors.New("tokensigner: the signature does not verify under the published key")
)

// Error carries the gRPC status code the API server receives for err.
type Error struct {
	Code codes.Code
	Err  error
}

// Error implements error.
func (e *Error) Error() string {
	return e.Err.Error()
}

// Unwrap returns the cause.
func (e *Error) Unwrap() error {
	return e.Err
}

// GRPCStatus is the status a gRPC server sends for the error.
func (e *Error) GRPCStatus() *status.Status {
	return status.New(e.Code, e.Err.Error())
}

// withCode gives err the gRPC code; an error that already carries one keeps it.
func withCode(code codes.Code, err error) error {
	var coded *Error
	if errors.As(err, &coded) {
		return err
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return &Error{Code: code, Err: err}
}
