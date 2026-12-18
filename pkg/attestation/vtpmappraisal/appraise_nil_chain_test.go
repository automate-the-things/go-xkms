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

package vtpmappraisal

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// A nil entry in a delivered host AK chain is no certificate: the
// appraisal reads the chain without it, whether or not any platform root is
// withdrawn, and never stops on it.
func TestAppraise_HostAKChainNilEntrySkipped(t *testing.T) {
	for name, withdraw := range map[string]bool{
		"no withdrawal":    false,
		"other withdrawal": true,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			intermediate := newAuthority(t, "host AK intermediate", w.akCA)
			w.hostAKUnder(intermediate, nil, intermediate.Certificate)
			if withdraw {
				unrelated := newAuthority(t, "unrelated CA", nil)
				appraisal.WithPlatformRoots(removedRoots{truststore.Fingerprint(unrelated.Certificate)})(w.quotes)
			}
			var err error
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("appraise stopped on a nil chain entry: %v", r)
					}
				}()
				_, err = w.appraise()
			}()
			if err != nil {
				t.Fatalf("appraise with a nil chain entry: %v", err)
			}
		})
	}
}
