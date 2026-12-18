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

package appraisal

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// movingWithdrawalRoots is a platform store without a snapshot whose one
// withdrawn root moves between quarantine and removal between reads: the
// first quarantine read finds it removed and the first removal read finds
// it quarantined again. No list changes, so the list positions are stable.
type movingWithdrawalRoots struct {
	root           *x509.Certificate
	quarantineRead int
}

func (m *movingWithdrawalRoots) CertificatesByPurpose(truststore.CertPurpose) ([]*x509.Certificate, error) {
	m.quarantineRead++
	if m.quarantineRead == 1 {
		return nil, nil
	}
	return []*x509.Certificate{m.root}, nil
}

func (m *movingWithdrawalRoots) RemovedFingerprints() ([]string, error) { return nil, nil }

func (m *movingWithdrawalRoots) RootListPositions() ([]truststore.RootListPosition, error) {
	return nil, nil
}

// A root withdrawn throughout the read, first removed and then quarantined
// again, is withdrawn: the compatibility path never judges by one read in
// which each part missed it.
func TestWithdrawnPlatformRoots_RootMovingBetweenWithdrawalsStaysWithdrawn(t *testing.T) {
	authority, err := appraisaltest.NewAuthority("moving root")
	if err != nil {
		t.Fatal(err)
	}
	a := &Appraiser{platformRoots: &movingWithdrawalRoots{root: authority.Certificate}}
	withdrawn, _, err := a.withdrawnPlatformRoots(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := withdrawn[truststore.Fingerprint(authority.Certificate)]; !ok {
		t.Fatalf("a root withdrawn throughout the read was judged trusted: %v", withdrawn)
	}
}
