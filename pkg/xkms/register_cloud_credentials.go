//go:build awskms || gcpkms || azurekv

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

package xkms

import (
	"fmt"
	"reflect"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// cloudCredentialSource returns the source a KMS factory's settings map holds
// under "credential_source", or nil when the entry is absent. An entry that is
// not a source is refused, and so is a nil pointer or nil function whose type
// is one: it would pass for a source and panic at the first request.
func cloudCredentialSource(config map[string]interface{}, name BackendType) (cloudidentity.Source, error) {
	v, present := config["credential_source"]
	if !present {
		return nil, nil
	}
	source, ok := v.(cloudidentity.Source)
	if !ok {
		return nil, &errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: fmt.Sprintf("%s: credential_source must be a cloudidentity.Source, got %T", name, v),
		}
	}
	if rv := reflect.ValueOf(v); (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Func) && rv.IsNil() {
		return nil, &errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: fmt.Sprintf("%s: credential_source must not be nil, got a nil %T", name, v),
		}
	}
	return source, nil
}
