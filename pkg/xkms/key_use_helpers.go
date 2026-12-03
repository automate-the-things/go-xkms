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
	"context"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// gateHelperKeyUse runs a package-level helper's use of the key kid names
// through the singleton service's shared admission and audit, so the helper
// is gated, charged and audited exactly as the service's own operation is.
//
// run is called with the attributes of the version selected under the gate:
// the current version, or, for a trial use, each enabled version newest
// first until one succeeds. The event names the version that ran. sizes
// are the bytes the use processes, charged against the key's allowance.
func gateHelperKeyUse(ctx context.Context, kid string, op keypolicy.Operation, trial bool, run func(b Backend, attrs *types.KeyAttributes) error, sizes ...uint64) error {
	b, attrs, err := getBackendForKID(kid)
	if err != nil {
		return err
	}
	// The key is resolved within the caller's tenant only: a call with no
	// tenant reaches untenanted keys, never a tenant-owned key of the same
	// name.
	tenant := recordTenant(scopedTenantIDFromContext(ctx))
	// The helpers are in-process calls: one with no identity of its own is
	// audited under the local service principal.
	ctx = auth.WithLocalCaller(ctx)
	svc, err := Get()
	if err != nil {
		return err
	}
	backendName := attrs.Backend
	if backendName == "" {
		backendName = svc.defaultBackendName()
	}
	k, err := svc.resolveKeyOf(ctx, b, backendName, attrs.CN, &tenant)
	if errors.Is(err, ErrKeyNotFound) {
		// The helpers have always reported a missing key with the
		// backend's sentinel; keep it in the chain.
		return fmt.Errorf("%w: %w", backend.ErrKeyNotFound, err)
	}
	if err != nil {
		return err
	}
	return svc.admitKeyRun(ctx, k, op, keyUse{trial: trial}, func() (string, error) {
		versions, err := k.selectVersions(0, trial)
		if err != nil {
			return "", err
		}
		var last error
		for _, v := range versions {
			if last = run(b, v.attrs); last == nil {
				return keyVersionList(v.number), nil
			}
		}
		if len(versions) == 1 {
			return keyVersionList(versions[0].number), last
		}
		return "", last
	}, sizes...)
}
