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

package appraisal_test

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const xkmsModule = "github.com/jeremyhahn/go-xkms"

// forbiddenImport reports why the package at importPath must not be in the
// dependency graph of the appraisal package or its sdk/go alias surface, or
// "" when it may be.
func forbiddenImport(importPath string) string {
	switch {
	case strings.Contains(importPath, "go-quicbaas"):
		return "go-quicbaas is a consumer of the appraisal, never a dependency"
	case strings.Contains(importPath, "go-trusted-platform"):
		return "go-trusted-platform is a consumer of the appraisal, never a dependency"
	}
	for _, server := range []string{"/pkg/server", "/pkg/api", "/cmd"} {
		prefix := xkmsModule + server
		if importPath == prefix || strings.HasPrefix(importPath, prefix+"/") {
			return "server-only package " + strings.TrimPrefix(prefix, xkmsModule+"/")
		}
	}
	return ""
}

// goListDeps runs `go list -deps` on patterns in dir and returns the import
// paths of every package in the graph.
func goListDeps(t *testing.T, dir string, patterns ...string) []string {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the import-graph check runs `go list -deps` and needs the go tool on PATH: %v", err)
	}
	args := append([]string{"list", "-deps", "-f", "{{.ImportPath}}"}, patterns...)
	cmd := exec.Command(goTool, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s in %s: %v\n%s", strings.Join(args, " "), dir, err, stderr.String())
	}
	deps := strings.Fields(string(out))
	if len(deps) == 0 {
		t.Fatalf("go %s in %s listed no packages", strings.Join(args, " "), dir)
	}
	return deps
}

// The appraisal is a library both hosts (go-quicbaas, go-trusted-platform)
// link: neither it nor the sdk/go package that re-exports it may pull in a
// consumer or a server-only package of go-xkms.
func TestAppraisalImportGraph(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	cases := []struct {
		name     string
		dir      string
		patterns []string
		want     string
	}{
		{"appraisal", root, []string{"./pkg/attestation/appraisal/..."}, xkmsModule + "/pkg/attestation/appraisal"},
		{"sdk/go alias surface", filepath.Join(root, "sdk", "go"), []string{"./attestation/appraisal/..."}, xkmsModule + "/sdk/go/attestation/appraisal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps := goListDeps(t, tc.dir, tc.patterns...)
			listed := false
			for _, dep := range deps {
				if dep == tc.want {
					listed = true
				}
				if why := forbiddenImport(dep); why != "" {
					t.Errorf("%s depends on %s: %s", tc.name, dep, why)
				}
			}
			if !listed {
				t.Errorf("go list -deps in %s did not list %s; the check ran on the wrong package", tc.dir, tc.want)
			}
			if placement := xkmsModule + "/pkg/attestation/placement"; !slices.Contains(deps, placement) {
				t.Errorf("go list -deps in %s did not list %s, which verifies the provider documents", tc.dir, placement)
			}
		})
	}
}

func TestForbiddenImport(t *testing.T) {
	cases := map[string]bool{
		"github.com/jeremyhahn/go-quicbaas/pkg/service":      true,
		"github.com/jeremyhahn/go-trusted-platform/pkg/tpm2": true,
		xkmsModule + "/pkg/server":                           true,
		xkmsModule + "/pkg/server/rest":                      true,
		xkmsModule + "/pkg/api/v1":                           true,
		xkmsModule + "/cmd/xkms":                             true,
		xkmsModule + "/pkg/attestation/appraisal":            false,
		xkmsModule + "/pkg/attestation/placement":            false,
		xkmsModule + "/pkg/apikeys":                          false,
		xkmsModule + "/pkg/serverless":                       false,
		xkmsModule + "/sdk/go":                               false,
		"crypto/x509":                                        false,
	}
	for importPath, want := range cases {
		if got := forbiddenImport(importPath) != ""; got != want {
			t.Errorf("forbiddenImport(%q) forbidden = %v, want %v", importPath, got, want)
		}
	}
}
