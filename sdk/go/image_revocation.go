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

package xkms

import (
	"context"
	"crypto/x509"
	"reflect"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// NewImageRevocationSource returns an ImageRevocationSource that asks the
// server behind client when its CA revoked a signing certificate, over any
// transport of the SDK. The caller needs the server's certs:read permission.
//
// The server knows only the certificates its own CA issued, by serial number,
// and reads every other one as not revoked. The roots of the ImageVerifier
// must therefore be those of that CA and no other.
//
// The source fails closed. A server that cannot be reached, a revocation store
// that cannot be read and an answer that contradicts itself are errors, and so
// is a revocation without its time, which is what a server older than the
// revoked_at field answers. The verifier refuses the attestation on each.
//
// A nil client, or a Client holding a nil pointer, returns a nil source, which NewImageVerifier refuses with
// ErrImageRevocationsRequired.
func NewImageRevocationSource(client Client) ImageRevocationSource {
	if client == nil {
		return nil
	}
	// A nil pointer in the interface is no client either.
	if v := reflect.ValueOf(client); v.Kind() == reflect.Pointer && v.IsNil() {
		return nil
	}
	return &clientRevocations{client: client}
}

// clientRevocations is the ImageRevocationSource over a client's IsRevoked.
type clientRevocations struct {
	client Client
}

// RevokedAt implements ImageRevocationSource.
func (r *clientRevocations) RevokedAt(ctx context.Context, certificate *x509.Certificate) (time.Time, bool, error) {
	if certificate == nil || certificate.SerialNumber == nil {
		return time.Time{}, false, &errs.Detail{Err: ErrInvalidRequest, Detail: "certificate with a serial number required"}
	}
	serial := certificate.SerialNumber.Text(16)
	status, err := r.client.IsRevoked(ctx, &IsRevokedRequest{SerialNumber: serial})
	if err != nil {
		return time.Time{}, false, &errs.Wrapped{Msg: "revocation of certificate " + serial, Err: err}
	}
	switch {
	case status == nil:
		return time.Time{}, false, &errs.Message{Msg: "revocation of certificate " + serial + ": the server gave no answer"}
	case status.Revoked && status.RevokedAt == nil:
		return time.Time{}, false, &errs.Message{Msg: "revocation of certificate " + serial + ": the server gave no revocation time"}
	case !status.Revoked && status.RevokedAt != nil:
		return time.Time{}, false, &errs.Message{Msg: "revocation of certificate " + serial + ": the server gave a revocation time for a certificate it calls not revoked"}
	case !status.Revoked:
		return time.Time{}, false, nil
	}
	return *status.RevokedAt, true, nil
}
