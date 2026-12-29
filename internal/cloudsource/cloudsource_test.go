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

type mapSource map[string]*cloudidentity.Credential

func (m mapSource) Credential(_ context.Context, audience string) (*cloudidentity.Credential, error) {
	return m[audience], nil
}

type sliceSource []*cloudidentity.Credential

func (s sliceSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return s[0], nil
}

type chanSource chan *cloudidentity.Credential

func (c chanSource) Credential(context.Context, string) (*cloudidentity.Credential, error) {
	return <-c, nil
}

func TestHoldsNil(t *testing.T) {
	for name, tc := range map[string]struct {
		source cloudidentity.Source
		want   bool
	}{
		"no source":    {source: nil, want: false},
		"nil pointer":  {source: (*structSource)(nil), want: true},
		"nil function": {source: funcSource(nil), want: true},
		"nil map":      {source: mapSource(nil), want: true},
		"nil slice":    {source: sliceSource(nil), want: true},
		"nil channel":  {source: chanSource(nil), want: true},
		"pointer":      {source: &structSource{}, want: false},
		"value":        {source: structSource{}, want: false},
		"function":     {source: funcSource(func() (*cloudidentity.Credential, error) { return nil, nil }), want: false},
		"map":          {source: mapSource{"audience": {}}, want: false},
		"empty map":    {source: mapSource{}, want: false},
		"slice":        {source: sliceSource{{}}, want: false},
		"empty slice":  {source: sliceSource{}, want: false},
		"channel":      {source: make(chanSource), want: false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, HoldsNil(tc.source))
		})
	}
}
