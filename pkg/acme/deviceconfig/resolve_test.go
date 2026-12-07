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

package deviceconfig

import (
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantOf(t *testing.T) {
	for _, tc := range []struct {
		name    string
		subject pkix.Name
		want    string
		err     error
	}{
		{name: "single OU", subject: pkix.Name{CommonName: "device-1", OrganizationalUnit: []string{"tenant-a"}}, want: "tenant-a"},
		{name: "no OU", subject: pkix.Name{CommonName: "device-1"}, err: ErrTenantRequired},
		{name: "two OUs", subject: pkix.Name{OrganizationalUnit: []string{"tenant-a", "tenant-b"}}, err: ErrTenantAmbiguous},
		{name: "empty OU", subject: pkix.Name{OrganizationalUnit: []string{""}}, err: ErrTenantRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TenantOf(tc.subject)
			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
