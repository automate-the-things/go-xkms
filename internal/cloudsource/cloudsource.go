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

// Package cloudsource holds the check on a cloud credential source that the KMS
// backends and their factories share, without a public function for it.
package cloudsource

import (
	"reflect"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
)

// HoldsNil reports whether source is a nil value of a type that is a source: a
// nil pointer, function, map, slice or channel, the kinds that can be nil and
// have methods. Such a value is not equal to nil, so it passes for a source and
// can panic or block at the first request. It is false for no source at all,
// and for an empty map or slice that is not nil.
func HoldsNil(source cloudidentity.Source) bool {
	v := reflect.ValueOf(source)
	switch v.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}
