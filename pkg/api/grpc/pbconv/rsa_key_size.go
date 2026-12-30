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
	"strconv"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// RSAKeySizeReason is the ErrorInfo.Reason of a status that carries a
// types.RSAKeySizeError: an RSA key was refused for its modulus size. A
// client (the PKCS#11 module's CKR_WRAPPING_KEY_SIZE_RANGE) branches on it,
// not on the message.
const RSAKeySizeReason = "RSA_KEY_SIZE"

// RSAKeySizeDomain is the ErrorInfo.Domain of an RSA key size refusal.
const RSAKeySizeDomain = "xkms.keysize"

// rsaKeySizeRequestedKey is the ErrorInfo.Metadata key of the refused size.
const rsaKeySizeRequestedKey = "requested"

// WithRSAKeySize returns stErr, a status error, with an ErrorInfo detail
// naming RSAKeySizeReason when cause carries a types.RSAKeySizeError, so
// RSAKeySizeFromStatus restores it on the client. Any other pair returns
// stErr as is.
func WithRSAKeySize(stErr, cause error) error {
	var sizeErr *types.RSAKeySizeError
	if stErr == nil || !errors.As(cause, &sizeErr) {
		return stErr
	}
	st, ok := status.FromError(stErr)
	if !ok || st == nil {
		return stErr
	}
	detailed, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason:   RSAKeySizeReason,
		Domain:   RSAKeySizeDomain,
		Metadata: map[string]string{rsaKeySizeRequestedKey: strconv.Itoa(sizeErr.Requested)},
	})
	if err != nil {
		return stErr
	}
	return detailed.Err()
}

// RSAKeySizeFromStatus restores a types.RSAKeySizeError on a status error
// that carries RSAKeySizeReason: errors.As(err, **types.RSAKeySizeError)
// then holds, and the status stays readable through status.FromError. Any
// other error is returned as is.
func RSAKeySizeFromStatus(err error) error {
	st, ok := status.FromError(err)
	if !ok || st == nil {
		return err
	}
	for _, d := range st.Details() {
		info, isInfo := d.(*errdetails.ErrorInfo)
		if !isInfo || info.GetReason() != RSAKeySizeReason || info.GetDomain() != RSAKeySizeDomain {
			continue
		}
		requested, _ := strconv.Atoi(info.GetMetadata()[rsaKeySizeRequestedKey])
		return &rsaKeySizeStatusError{st: st, size: &types.RSAKeySizeError{Requested: requested}}
	}
	return err
}

// rsaKeySizeStatusError is an RSA key size refusal received from a peer.
type rsaKeySizeStatusError struct {
	st   *status.Status
	size *types.RSAKeySizeError
}

func (e *rsaKeySizeStatusError) Error() string { return e.st.Err().Error() }

// Unwrap exposes the restored types.RSAKeySizeError.
func (e *rsaKeySizeStatusError) Unwrap() error { return e.size }

// GRPCStatus keeps the peer's status readable through status.FromError.
func (e *rsaKeySizeStatusError) GRPCStatus() *status.Status { return e.st }
