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

package ca

import (
	"crypto/x509"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
)

// ProfileExtKeyUsage resolves a profile as issuance does: the built-in
// workload profile, a TLS profile registered under another name and the
// empty name all answer their TLS usages, code signing does not, and an
// unknown name is an error (finding 4 of #3319 round 16).
func TestProfileExtKeyUsage_ResolvesAsIssuance(t *testing.T) {
	c := setupTestCA(t)
	var _ provider.ProfileUsageCA = c
	const alias = "workload-alias-3319"
	if err := c.Profiles().Register(alias, NewX509SVIDProfile()); err != nil {
		t.Fatalf("register %s: %v", alias, err)
	}
	tls := func(usages []x509.ExtKeyUsage) bool {
		return slices.Contains(usages, x509.ExtKeyUsageServerAuth) || slices.Contains(usages, x509.ExtKeyUsageClientAuth)
	}
	for _, name := range []string{"", ProfileNameX509SVID, alias, "Server"} {
		usages, err := c.ProfileExtKeyUsage(name)
		if err != nil || !tls(usages) {
			t.Fatalf("ProfileExtKeyUsage(%q) = %v, %v; want TLS usages", name, usages, err)
		}
	}
	usages, err := c.ProfileExtKeyUsage("code-signing")
	if err != nil || tls(usages) {
		t.Fatalf("ProfileExtKeyUsage(code-signing) = %v, %v; want no TLS usage", usages, err)
	}
	if _, err := c.ProfileExtKeyUsage("no-such-profile-3319"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("ProfileExtKeyUsage(unknown) = %v, want ErrProfileNotFound", err)
	}
}
