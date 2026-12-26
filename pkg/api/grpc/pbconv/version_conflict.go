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

package pbconv

import (
	"errors"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// VersionConflictReason is the ErrorInfo.Reason of a status that carries
// keyversion.ErrVersionConflict: a request named a key version or scheme
// other than the current one (a rotation, taken by the caller as one). A
// client branches on it, not on the message.
const VersionConflictReason = "KEY_VERSION_CONFLICT"

// VersionConflictDomain is the ErrorInfo.Domain of a version conflict.
const VersionConflictDomain = "xkms.keyversion"

// VersionConflictStatus is the status err takes on the wire with code: when
// err is a keyversion.ErrVersionConflict, it carries an ErrorInfo detail
// with VersionConflictReason, so VersionConflictFromStatus restores the
// sentinel on the client.
func VersionConflictStatus(code codes.Code, err error) error {
	st := status.New(code, err.Error())
	if !errors.Is(err, keyversion.ErrVersionConflict) {
		return st.Err()
	}
	if detailed, derr := st.WithDetails(&errdetails.ErrorInfo{Reason: VersionConflictReason, Domain: VersionConflictDomain}); derr == nil {
		st = detailed
	}
	return st.Err()
}

// VersionConflictFromStatus restores keyversion.ErrVersionConflict on a
// status error that carries VersionConflictReason: errors.Is(err,
// keyversion.ErrVersionConflict) then holds, and the status stays readable
// through status.FromError. Any other error is returned as is.
func VersionConflictFromStatus(err error) error {
	st, ok := status.FromError(err)
	if !ok || st == nil {
		return err
	}
	for _, d := range st.Details() {
		if info, isInfo := d.(*errdetails.ErrorInfo); isInfo && info.GetReason() == VersionConflictReason && info.GetDomain() == VersionConflictDomain {
			return &versionConflictError{st: st}
		}
	}
	return err
}

// versionConflictError is a version-conflict status received from a peer.
type versionConflictError struct {
	st *status.Status
}

func (e *versionConflictError) Error() string { return e.st.Err().Error() }

// Is reports keyversion.ErrVersionConflict.
func (e *versionConflictError) Is(target error) bool { return target == keyversion.ErrVersionConflict }

// GRPCStatus keeps the peer's status readable through status.FromError.
func (e *versionConflictError) GRPCStatus() *status.Status { return e.st }
