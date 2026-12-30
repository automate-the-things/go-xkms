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

//go:build integration

// This file carries what remains of test/integration/cactl's
// cactl_transport_matrix_test.go after go-xkms#949's port to xkmsctl.
//
// That file iterated every case (status, stats, tenant/EAB lifecycle,
// certificate/account listing, output formats, error handling) across
// transports. The matrix now lives in forEachACMETransport (harness.go),
// which runs cli_test.go, account_test.go and the filtered-list case below
// once per XKMSCTL_ACME_TRANSPORTS entry, so this file keeps only the
// assertions cli_test.go does not already cover.
package acmeadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestXkmsctlCertListFiltered tests "xkmsctl acme cert list --status": each
// filtered list must hold only certificates of that status, and exactly the
// ones the unfiltered list carries with it, so a transport that drops the
// filter fails as soon as the store holds any certificate. An empty store
// skips rather than passing on an empty list either way.
func TestXkmsctlCertListFiltered(t *testing.T) {
	cfg := newXkmsctlConfig()
	if err := findXkmsctlBinary(cfg); err != nil {
		t.Fatalf("xkmsctl binary not found: %v", err)
	}

	forEachACMETransport(t, cfg, func(t *testing.T, cfg *xkmsctlConfig) {
		all := listCertsFiltered(t, cfg, "")
		if all.total() == 0 {
			t.Skip("the store holds no certificates, so a status filter has nothing to exclude")
		}
		onePage := len(all.Certificates) == all.total()

		for _, status := range []string{"valid", "revoked"} {
			t.Run(status, func(t *testing.T) {
				got := listCertsFiltered(t, cfg, status)
				for _, c := range got.Certificates {
					assert.Equal(t, status, c.Status,
						"cert list --status %s returned certificate %s", status, c.SerialNumber)
				}

				want, others := 0, 0
				for _, c := range all.Certificates {
					if c.Status == status {
						want++
					} else {
						others++
					}
				}
				if onePage {
					assert.Equal(t, want, got.total(),
						"cert list --status %s total should count only %s certificates", status, status)
					assert.Len(t, got.Certificates, want,
						"cert list --status %s should list exactly the %s certificates", status, status)
				}
				if others > 0 {
					assert.Less(t, got.total(), all.total(),
						"cert list --status %s should exclude certificates of other statuses", status)
				}
			})
		}
	})
}

// certListPage is the JSON shape of "xkmsctl acme cert list -o json".
type certListPage struct {
	Certificates []struct {
		SerialNumber string `json:"serial_number"`
		Status       string `json:"status"`
	} `json:"certificates"`
	Pagination struct {
		Total int `json:"total"`
	} `json:"pagination"`
}

// total is the pagination total, or the number listed when a transport
// reports no pagination.
func (p certListPage) total() int {
	if p.Pagination.Total > len(p.Certificates) {
		return p.Pagination.Total
	}
	return len(p.Certificates)
}

// listCertsFiltered lists up to 100 certificates, filtered by status unless
// status is empty.
func listCertsFiltered(t *testing.T, cfg *xkmsctlConfig, status string) certListPage {
	t.Helper()
	args := []string{"cert", "list", "--per-page", "100", "-o", "json"}
	if status != "" {
		args = append(args, "--status", status)
	}
	output, err := runAcme(cfg, args...)
	require.NoError(t, err, "cert list %v should succeed", args)

	var page certListPage
	parseJSON(t, output, &page)
	return page
}

// TestXkmsctlTenantCreateMissingName tests that "xkmsctl tenant create"
// without --name fails (cmd/xkmsctl/tenant.go: ErrTenantNameRequired).
func TestXkmsctlTenantCreateMissingName(t *testing.T) {
	cfg := newXkmsctlConfig()
	if err := findXkmsctlBinary(cfg); err != nil {
		t.Fatalf("xkmsctl binary not found: %v", err)
	}

	// The first admin is named, so the name is the only thing missing.
	xerr := requireFail(t, cfg, "tenant", append([]string{"create", "--id", "missing-name-test"}, firstAdminArgs(t)...)...)
	assert.True(t, len(xerr.Stderr) > 0 || len(xerr.Stdout) > 0,
		"should have error output for missing tenant name")
}
