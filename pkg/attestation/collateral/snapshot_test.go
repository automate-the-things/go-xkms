package collateral_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral/collateraltest"
)

// A snapshot answers from the state the cache had when it was taken, whatever
// kind of collateral a later Put brings; the live view sees the Put.
func TestSnapshotSeesNoLaterPut(t *testing.T) {
	p := newPKI(t)
	put := func(c *collateral.Cache, b collateral.Bundle) {
		t.Helper()
		if err := c.Put(tenantA, b); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	arkList := func(from time.Time, revoked bool) collateral.Bundle {
		der := collateraltest.CRL(t, p.ark, p.arkKey, from, p.now.Add(time.Hour))
		if revoked {
			der = collateraltest.CRL(t, p.ark, p.arkKey, from, p.now.Add(time.Hour), p.ask.SerialNumber)
		}
		return collateral.Bundle{RevocationLists: [][]byte{der}}
	}

	for _, tc := range []struct {
		name string
		held bool // the tenant holds a list before the snapshot
		want error
	}{
		{"a tenant with a list", true, nil},
		{"a tenant with nothing", false, collateral.ErrCollateralUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := collateral.NewCache(nil)
			if tc.held {
				put(cache, arkList(p.now.Add(-3*time.Hour), false))
			}
			live := cache.Tenant(tenantA)
			snap := live.Snapshot()
			put(cache, p.bundle(t))
			if _, err := live.CheckTDXPlatform(p.pck, teeSVN, p.root, p.now); err != nil {
				t.Errorf("the live view's TCB info: %v", err)
			}
			if _, err := live.CheckTDQE(p.qeReport(4), p.root, p.now); err != nil {
				t.Errorf("the live view's QE identity: %v", err)
			}
			put(cache, arkList(p.now.Add(-time.Second), true))

			if err := live.CheckRevocation(collateral.VendorAMD, p.amdChain(), p.now); !errors.Is(err, collateral.ErrRevoked) {
				t.Errorf("the live view = %v, want ErrRevoked", err)
			}
			if err := snap.CheckRevocation(collateral.VendorAMD, p.amdChain(), p.now); !errors.Is(err, tc.want) {
				t.Errorf("the snapshot = %v, want %v", err, tc.want)
			}
			if len(live.Certificates()) == 0 || len(snap.Certificates()) != 0 {
				t.Errorf("certificates: live %d, snapshot %d, want some and none", len(live.Certificates()), len(snap.Certificates()))
			}
			if _, err := snap.CheckTDXPlatform(p.pck, teeSVN, p.root, p.now); !errors.Is(err, collateral.ErrCollateralUnavailable) {
				t.Errorf("the snapshot's TCB info = %v, want ErrCollateralUnavailable", err)
			}
			if _, err := snap.CheckTDQE(p.qeReport(4), p.root, p.now); !errors.Is(err, collateral.ErrCollateralUnavailable) {
				t.Errorf("the snapshot's QE identity = %v, want ErrCollateralUnavailable", err)
			}
		})
	}
}

// A view of no cache stays one: its snapshot refuses as it does.
func TestSnapshotOfNoCache(t *testing.T) {
	var none *collateral.View
	if got := none.Snapshot(); got != nil {
		t.Errorf("the snapshot of a nil view = %v, want nil", got)
	}
	p := newPKI(t)
	if err := new(collateral.View).Snapshot().CheckRevocation(collateral.VendorAMD, p.amdChain(), p.now); !errors.Is(err, collateral.ErrCollateralUnavailable) {
		t.Errorf("the snapshot of a zero view = %v, want ErrCollateralUnavailable", err)
	}
}
