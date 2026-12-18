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

package main

import (
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// compatibilityInventoryPath is the public-surface inventory (SPEC row
// public-surface-stability).
const compatibilityInventoryPath = "../../docs/release/compatibility.md"

// adminPrefixHeading heads the inventory's table of the admin route prefixes
// xkmsd mounts on its unified listener.
const adminPrefixHeading = "#### Admin route prefixes on the unified listener"

// documentedAdminPrefixes returns the prefixes of the inventory's admin
// prefix table: the code span of each row's first cell.
func documentedAdminPrefixes(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(compatibilityInventoryPath)
	require.NoError(t, err)
	_, section, found := strings.Cut(string(data), adminPrefixHeading+"\n")
	require.True(t, found, "%s lacks the heading %q", compatibilityInventoryPath, adminPrefixHeading)
	if end := strings.Index(section, "\n#"); end >= 0 {
		section = section[:end]
	}
	var prefixes []string
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cell := strings.TrimPrefix(line, "| `")
		prefix, _, ok := strings.Cut(cell, "`")
		require.True(t, ok, "malformed prefix row %q", line)
		prefixes = append(prefixes, prefix)
	}
	require.NotEmpty(t, prefixes, "the admin prefix table of %s lists no prefix", compatibilityInventoryPath)
	return prefixes
}

// underPrefix reports whether path is prefix or lies below it.
func underPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// TestAdminRouteInventory_PrefixesMatchTheMountedTable holds the inventory's
// admin prefix table to what xkmsd mounts on the unified listener: every
// route of the admin registration table lies under a documented prefix, the
// admin SPA prefix is documented, and no documented prefix is left without a
// route or the SPA.
func TestAdminRouteInventory_PrefixesMatchTheMountedTable(t *testing.T) {
	documented := documentedAdminPrefixes(t)
	used := map[string]bool{}

	routes := adminRoutes()
	require.NotEmpty(t, routes)
	for _, rt := range routes {
		var match string
		for _, prefix := range documented {
			if underPrefix(rt.Path, prefix) && len(prefix) > len(match) {
				match = prefix
			}
		}
		require.NotEmpty(t, match, "admin route %s %s lies under no prefix the inventory lists (%v)",
			rt.Method, rt.Path, documented)
		used[match] = true
	}

	require.Contains(t, documented, adminUIPrefix, "the inventory does not list the admin SPA prefix")
	used[adminUIPrefix] = true

	var unused []string
	for _, prefix := range documented {
		if !used[prefix] {
			unused = append(unused, prefix)
		}
	}
	sort.Strings(unused)
	require.Empty(t, unused, "the inventory lists admin prefixes xkmsd does not mount")
}
