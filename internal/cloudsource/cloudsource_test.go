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

package cloudsource

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
)

type funcSource func() (*cloudidentity.Credential, error)

func (f funcSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return f()
}

type structSource struct{}

func (structSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return nil, cloudidentity.ErrNoSource
}

func TestHoldsNil(t *testing.T) {
	for name, tc := range map[string]struct {
		source cloudidentity.Source
		want   bool
	}{
		"no source":    {source: nil, want: false},
		"nil pointer":  {source: (*structSource)(nil), want: true},
		"nil function": {source: funcSource(nil), want: true},
		"pointer":      {source: &structSource{}, want: false},
		"value":        {source: structSource{}, want: false},
		"function":     {source: funcSource(func() (*cloudidentity.Credential, error) { return nil, nil }), want: false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, HoldsNil(tc.source))
		})
	}
}
