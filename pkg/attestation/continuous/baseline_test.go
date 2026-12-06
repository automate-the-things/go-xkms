package continuous

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// namingSource quotes honestly over pcrs and names baseline as the
// reference values to appraise against, whatever the verifier trusts.
type namingSource struct {
	inner    *fixtureSource
	baseline string
}

func (s namingSource) Collect(ctx context.Context, tenant, deviceID string, nonce []byte) (*appraisal.AppraiseQuoteRequest, error) {
	req, err := s.inner.Collect(ctx, tenant, deviceID, nonce)
	if err != nil {
		return nil, err
	}
	req.ReferenceValues = s.baseline
	return req, nil
}

// TestEngine_BaselineComesFromTrustedConfiguration: a tenant holds two valid
// baselines. A device whose measurements match the other baseline, and whose
// response names it, does not verify: the engine appraises against the
// baseline configured for the device, never the one the evidence names.
func TestEngine_BaselineComesFromTrustedConfiguration(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	silverPCRs := appraisaltest.PCRValues(1, 2, 3)
	silver, err := appraisaltest.SignCoRIM(silverPCRs, w.rvKey, []*x509.Certificate{w.rvCert})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutReferenceValues(ctx, w.tenant, &appraisal.PutReferenceValuesRequest{Name: "silver", SignedCoRIM: silver}); err != nil {
		t.Fatal(err)
	}
	silverDevice := &fixtureSource{ak: w.source.ak, pcrs: silverPCRs, tampered: map[string]bool{}, nonces: map[string][][]byte{}}

	// dev-1 is configured for golden; its response names silver.
	named := newEngine(t, w, Config{Source: namingSource{inner: silverDevice, baseline: "silver"}})
	v, err := named.Reattest(ctx, w.tenant, "dev-1")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if v.Verified {
		t.Fatalf("verdict = %+v: the device chose its own baseline", v)
	}

	// dev-2 is configured for silver; its response names golden.
	w.keys.setBaseline("dev-2", "silver")
	configured := newEngine(t, w, Config{Source: namingSource{inner: silverDevice, baseline: "golden"}})
	v, err = configured.Reattest(ctx, w.tenant, "dev-2")
	if err != nil {
		t.Fatalf("Reattest: %v", err)
	}
	if !v.Verified {
		t.Fatalf("verdict = %+v, want verified against the configured silver baseline", v)
	}
}
