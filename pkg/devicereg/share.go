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

package devicereg

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxSubjectLen is the longest share subject ValidateSubject accepts, in
// bytes.
const maxSubjectLen = 256

// Share grants one identity of the device's tenant use of a paired device.
type Share struct {
	// Subject is the identity granted use of the device (ValidateSubject).
	Subject string `json:"subject"`
	// SharedAt is when the share was granted.
	SharedAt time.Time `json:"shared_at"`
	// SharedBy is the principal that granted the share.
	SharedBy string `json:"shared_by,omitempty"`
}

// SharedWith reports whether the device holds a share for subject.
func (d *Device) SharedWith(subject string) bool {
	_, found := slices.BinarySearchFunc(d.Shares, subject, compareShareSubject)
	return found
}

// compareShareSubject orders a share against a subject, by Subject.
func compareShareSubject(s Share, subject string) int { return strings.Compare(s.Subject, subject) }

// ValidateSubject reports whether subject names one identity a share can
// grant: 1 to 256 bytes of valid UTF-8 with no control character.
func ValidateSubject(subject string) error {
	if subject == "" || len(subject) > maxSubjectLen || !utf8.ValidString(subject) ||
		strings.ContainsFunc(subject, unicode.IsControl) {
		return fmt.Errorf("%w: subject %q", ErrInvalidShare, subject)
	}
	return nil
}

// Share grants share.Subject use of tenant's device id. It refuses an
// invalid subject or a share with no time (ErrInvalidShare) and a revoked
// device (ErrDeviceRevoked). A subject the device is already shared with
// keeps its first share; the call succeeds. The write is a compare-and-swap
// as Revoke's, a StoreError matching ErrShareConflict when every swap lost.
func (r *Registry) Share(ctx context.Context, tenant, id string, share Share) error {
	if err := ValidateSubject(share.Subject); err != nil {
		return err
	}
	if share.SharedAt.IsZero() {
		return fmt.Errorf("%w: a share needs a time", ErrInvalidShare)
	}
	return r.update(ctx, "share", tenant, id, ErrShareConflict, func(device *Device) (bool, error) {
		if !device.Active() {
			return false, fmt.Errorf("%w: %q", ErrDeviceRevoked, id)
		}
		at, found := slices.BinarySearchFunc(device.Shares, share.Subject, compareShareSubject)
		if found {
			return false, nil
		}
		device.Shares = slices.Insert(slices.Clone(device.Shares), at, share)
		return true, nil
	})
}

// Unshare withdraws subject's use of tenant's device id, active or revoked.
// A subject the device is not shared with is a success: the share is gone
// either way. The write is a compare-and-swap as Share's.
func (r *Registry) Unshare(ctx context.Context, tenant, id, subject string) error {
	if err := ValidateSubject(subject); err != nil {
		return err
	}
	return r.update(ctx, "unshare", tenant, id, ErrShareConflict, func(device *Device) (bool, error) {
		at, found := slices.BinarySearchFunc(device.Shares, subject, compareShareSubject)
		if !found {
			return false, nil
		}
		device.Shares = slices.Delete(slices.Clone(device.Shares), at, at+1)
		return true, nil
	})
}
