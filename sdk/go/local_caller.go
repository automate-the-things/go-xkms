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

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// LocalServiceSubject is the principal a key use is audited under when a
// trusted in-process caller bound no identity of its own.
const LocalServiceSubject = auth.LocalServiceSubject

// WithLocalCaller marks ctx as a trusted in-process call into the service, so
// the audit events of its key uses name LocalServiceSubject when ctx carries
// no identity. It grants no role and changes no authorization decision.
func WithLocalCaller(ctx context.Context) context.Context {
	return auth.WithLocalCaller(ctx)
}
