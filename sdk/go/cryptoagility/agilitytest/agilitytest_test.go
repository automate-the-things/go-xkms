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

package agilitytest_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/cryptoagility"
	"github.com/jeremyhahn/go-xkms/sdk/go/cryptoagility/agilitytest"
)

// TestRun_ConsumerImplementation runs the suite as another repository does,
// with SDK names only, on an implementation of the evidence binding digest
// with a clock of its own.
func TestRun_ConsumerImplementation(t *testing.T) {
	const use = cryptoagility.UseEvidenceBindingDigest
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	message := []byte("evidence")
	digests := map[cryptoagility.Name]func() string{
		"SHA-256": func() string { return fmt.Sprintf("%x", sha256.Sum256(message)) },
		"SHA-384": func() string { return fmt.Sprintf("%x", sha512.Sum384(message)) },
		"SHA-512": func() string { return fmt.Sprintf("%x", sha512.Sum512(message)) },
	}
	names := []cryptoagility.Name{"SHA-256", "SHA-384", "SHA-512"}

	agilitytest.Run(t, agilitytest.Config{
		Use:   use,
		Names: names,
		Now:   func() time.Time { return now },
		Make: func(_ testing.TB, p agilitytest.Policies, name cryptoagility.Name) (any, error) {
			if p.Unreadable != nil {
				return nil, p.Unreadable
			}
			if err := cryptoagility.Permit(use, name, p.Operator, p.Tenant); err != nil {
				return nil, err
			}
			return digests[name](), nil
		},
		Verify: func(_ testing.TB, p agilitytest.Policies, name cryptoagility.Name, product any) error {
			if p.Unreadable != nil {
				return p.Unreadable
			}
			if err := cryptoagility.PermitVerify(use, name, p.Operator, p.Tenant, now); err != nil {
				return err
			}
			if product != digests[name]() {
				return fmt.Errorf("digest %v does not match", product)
			}
			return nil
		},
		Choice: &agilitytest.Choice{Choose: func(_ testing.TB, p agilitytest.Policies) (cryptoagility.Name, error) {
			if p.Unreadable != nil {
				return "", p.Unreadable
			}
			allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(names...), p.Operator, p.Tenant, nil)
			if err != nil {
				return "", err
			}
			return cryptoagility.Choose(use, allowed, p.Operator, p.Tenant, nil)
		}},
	})
}
