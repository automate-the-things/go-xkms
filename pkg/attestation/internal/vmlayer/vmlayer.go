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

// Package vmlayer carries the vm layer signer of a virtual TPM appraisal
// into the quote appraisal it runs, so the signed vm result is kept with
// the stored appraisal under the one identifier.
package vmlayer

import "context"

// Sign signs the vm layer result of the final, not yet kept appraisal
// result and returns its token, or "" when no vm result is issued. An error
// fails the appraisal, which is then not kept.
type Sign func(result any) (string, error)

type key struct{}

// With returns ctx carrying sign.
func With(ctx context.Context, sign Sign) context.Context {
	return context.WithValue(ctx, key{}, sign)
}

// From returns the signer ctx carries, or nil.
func From(ctx context.Context) Sign {
	sign, _ := ctx.Value(key{}).(Sign)
	return sign
}
