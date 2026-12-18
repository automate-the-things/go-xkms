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
	"crypto/x509"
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


// A nil entry in a delivered guest AK chain is no certificate either: the
// vTPM AK check and the VM quote appraisal read the same chain without
// it, so the appraisal affirms instead of stopping on the entry (#3481).
func TestAppraise_GuestAKChainNilEntrySkipped(t *testing.T) {
	w := newWorld(t)
	intermediate := newAuthority(t, "guest AK intermediate", w.akCA)
	w.vtpmAK.Certificate = akCert(t, intermediate, &w.vtpmAK.Key.PublicKey, w.ev.VTPMEKCertificate, true)
	w.ev.VTPMAKCertificate = w.vtpmAK.Certificate
	w.ev.VTPMAKChain = []*x509.Certificate{nil, intermediate.Certificate}
	var (
		res *Result
		err error
	)
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("appraise stopped on a nil guest chain entry: %v", r)
			}
		}()
		res, err = w.appraise()
	}()
	if err != nil {
		t.Fatalf("appraise with a nil guest chain entry: %v", err)
	}
	if res == nil || res.Token == "" {
		t.Fatalf("appraise with a nil guest chain entry: no signed vm result")
	}
}
