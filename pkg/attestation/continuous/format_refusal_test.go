package continuous

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// formatRefuser refuses every quote for want of a registered format once
// refuse is set, and appraises before that.
type formatRefuser struct {
	Appraiser
	refuse bool
}

func (f *formatRefuser) AppraiseQuote(ctx context.Context, tenant string, req *appraisal.AppraiseQuoteRequest) (*appraisal.AttestationResult, error) {
	if !f.refuse {
		return f.Appraiser.AppraiseQuote(ctx, tenant, req)
	}
	return nil, &format.Error{Format: appraisal.PlatformClassTPM, Err: format.ErrUnknownFormat}
}

// An appraiser without the evidence format refuses every device, which no
// device can repair: the caller gets the refusal, and the verdict that replaces
// an earlier verified one is stored and published. Another appraiser failure
// stays a verdict alone.
func TestEngine_UnregisteredFormatReachesTheCaller(t *testing.T) {
	w := newWorld(t)
	pub := newRecordingPublisher(4)
	store := newTestStore(t)
	refuser := &formatRefuser{Appraiser: w.app}
	engine := newEngine(t, w, Config{Store: store, Appraiser: refuser, Publishers: []Publisher{pub}})
	ctx := context.Background()

	if v, err := engine.Reattest(ctx, w.tenant, "dev-1"); err != nil || !v.Verified {
		t.Fatalf("Reattest = %+v, %v, want verified", v, err)
	}
	refuser.refuse = true
	v, err := engine.Reattest(ctx, w.tenant, "dev-1")
	var refusal *format.Error
	if !errors.As(err, &refusal) || refusal.Format != appraisal.PlatformClassTPM {
		t.Fatalf("Reattest error = %v, want the appraiser's *format.Error", err)
	}
	if v.Verified || v.Result != nil || v.Cause != CauseAppraisalFailed {
		t.Fatalf("verdict = %+v, want unverified with cause %q", v, CauseAppraisalFailed)
	}
	latest, err := store.LatestVerdict(ctx, w.tenant, "dev-1")
	if err != nil || latest.Verified || latest.Cause != CauseAppraisalFailed {
		t.Fatalf("stored verdict = %+v, %v, want the refusal's", latest, err)
	}
	if got := pub.all(); len(got) != 2 || got[1].Verified {
		t.Fatalf("published = %+v, want the unverified verdict too", got)
	}

	engine = newEngine(t, w, Config{Appraiser: errAppraiser{}})
	if v, err := engine.Reattest(ctx, w.tenant, "dev-1"); err != nil || v.Cause != CauseAppraisalFailed {
		t.Fatalf("Reattest = %+v, %v, want a verdict and no error", v, err)
	}
}
