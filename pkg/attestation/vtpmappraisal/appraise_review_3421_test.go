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
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// hostAKUnder reissues the world's host AK under issuer, delivered with
// chain, and has it sign the binding quote again. The vTPM AK stays under
// the world's AK CA: the host and guest AKs have different issuers.
func (w *world) hostAKUnder(issuer *appraisaltest.Authority, chain ...*x509.Certificate) {
	w.t.Helper()
	key := newKey(w.t)
	w.hostAK = &appraisaltest.AttestationKey{Key: key, Certificate: akCert(w.t, issuer, &key.PublicKey, w.ev.HostEKCertificate, false)}
	w.ev.HostAKCertificate = w.hostAK.Certificate
	w.ev.HostAKChain = chain
	w.ev.Binding = w.bindingBy(w.hostAK)
}

// Withdrawing the host AK's issuer after the host's appraisal refuses the
// next vm result at once, though the stored host result is fresh and
// affirming (SPEC trust-roots: immediate withdrawal).
func TestAppraise_HostAKIssuerWithdrawnAfterHostAppraisalRefused(t *testing.T) {
	for name, setup := range map[string]func(w *world) *appraisaltest.Authority{
		// The host AK under an intermediate of the endorsed AK CA,
		// delivered with it: the intermediate is withdrawn.
		"delivered intermediate": func(w *world) *appraisaltest.Authority {
			intermediate := newAuthority(w.t, "host AK intermediate", w.akCA)
			w.hostAKUnder(intermediate, intermediate.Certificate)
			return intermediate
		},
		// The host AK under its own endorsed ak-root: the root is
		// withdrawn while the tenant still endorses it.
		"endorsed root": func(w *world) *appraisaltest.Authority {
			root := newAuthority(w.t, "host AK CA", nil)
			if _, err := w.quotes.PutEndorsement(w.ctx, w.recordTenant, &appraisal.PutEndorsementRequest{Name: "host-ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: root.CertificatePEM()}); err != nil {
				w.t.Fatalf("endorse the host AK CA: %v", err)
			}
			w.hostAKUnder(root)
			return root
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			issuer := setup(w)
			if _, err := w.appraise(); err != nil {
				t.Fatalf("before the withdrawal: %v", err)
			}
			appraisal.WithPlatformRoots(removedRoots{truststore.Fingerprint(issuer.Certificate)})(w.quotes)
			w.refused(ErrHostAKRefused)
		})
	}
}

// A host AK whose intermediate is not delivered does not chain to the AK
// anchors: the stored host result alone admits no binding quote.
func TestAppraise_HostAKChainMissingRefused(t *testing.T) {
	w := newWorld(t)
	w.hostAKUnder(newAuthority(t, "host AK intermediate", w.akCA))
	w.refused(ErrHostAKRefused)
}
