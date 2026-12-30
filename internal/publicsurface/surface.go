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

// Package publicsurface renders public surfaces of xkms as golden lines and
// compares them against their goldens: the guards of docs/SPEC.md row
// public-surface-stability. A surface is a sorted list of lines, one per
// element a client depends on; a golden line missing from the surface is a
// removed or changed element (an incompatible change), a surface line
// missing from the golden is an added element the golden must list.
package publicsurface

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

// ErrSurfaceChanged reports a surface that no longer matches its golden.
var ErrSurfaceChanged = errors.New("public surface changed against its golden")

// Diff returns the golden lines missing from got (removed or changed
// elements: incompatible) and the lines of got the golden lacks (added
// elements), each in the order of its input.
func Diff(golden, got []string) (removed, added []string) {
	set := func(lines []string) map[string]bool {
		m := make(map[string]bool, len(lines))
		for _, l := range lines {
			m[l] = true
		}
		return m
	}
	g, c := set(golden), set(got)
	for _, l := range golden {
		if !c[l] {
			removed = append(removed, l)
		}
	}
	for _, l := range got {
		if !g[l] {
			added = append(added, l)
		}
	}
	return removed, added
}

// Check compares got against golden and returns ErrSurfaceChanged, naming
// every removed and added line, when they differ. An empty got is refused:
// a surface that renders nothing is a broken renderer, not a match.
func Check(name string, golden, got []string) error {
	if len(got) == 0 {
		return fmt.Errorf("%w: %s renders no lines", ErrSurfaceChanged, name)
	}
	if len(golden) == 0 {
		return fmt.Errorf("%w: %s golden lists no lines", ErrSurfaceChanged, name)
	}
	removed, added := Diff(golden, got)
	if len(removed) == 0 && len(added) == 0 {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d removed or changed (incompatible), %d added (unlisted)", name, len(removed), len(added))
	for _, l := range removed {
		fmt.Fprintf(&b, "\n  - %s", l)
	}
	for _, l := range added {
		fmt.Fprintf(&b, "\n  + %s", l)
	}
	return fmt.Errorf("%w: %s", ErrSurfaceChanged, b.String())
}

// ReadGolden returns the lines of the golden at path, comments (#) and
// blank lines skipped.
func ReadGolden(path string) ([]string, error) {
	f, err := os.Open(path) // #nosec G304 -- golden path is a test fixture chosen by the caller
	if err != nil {
		return nil, fmt.Errorf("open surface golden %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read surface golden %s: %w", path, err)
	}
	return lines, nil
}

// WriteGolden writes header (comment lines, each starting with #) and lines
// to path.
func WriteGolden(path, header string, lines []string) error {
	body := header + strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return fmt.Errorf("write surface golden %s: %w", path, err)
	}
	return nil
}

// sortedUnique sorts lines and drops duplicates.
func sortedUnique(lines []string) []string {
	sort.Strings(lines)
	out := lines[:0]
	for i, l := range lines {
		if i > 0 && l == lines[i-1] {
			continue
		}
		out = append(out, l)
	}
	return out
}
