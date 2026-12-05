package xkms

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

// TestShamirShareRoundTripsThroughProtected proves the ShamirShare
// compatibility type survives the go-qrdb v0.58 move to protected shares:
// a share in the original JSON shape protects, verifies and converts back
// unchanged.
func TestShamirShareRoundTripsThroughProtected(t *testing.T) {
	// [version:1][x:1][y...]: version 1, x = 1, a 4-byte y.
	value := base64.StdEncoding.EncodeToString([]byte{1, 1, 0xde, 0xad, 0xbe, 0xef})
	in := &ShamirShare{Index: 1, Threshold: 2, Total: 3, Value: value, Metadata: map[string]string{"holder": "a"}}

	p, err := in.protect()
	if err != nil {
		t.Fatalf("protect: %v", err)
	}
	t.Cleanup(p.Destroy)
	if p.Index != 1 || p.Threshold != 2 || p.Total != 3 || p.Metadata["holder"] != "a" {
		t.Fatalf("protected share = %d/%d/%d %v, want 1/2/3 holder=a", p.Index, p.Threshold, p.Total, p.Metadata)
	}
	raw, err := p.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var out ShamirShare
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Value != in.Value {
		t.Fatalf("value = %q, want %q", out.Value, in.Value)
	}
}

func TestShamirShareNilRefused(t *testing.T) {
	var s *ShamirShare
	if p, err := s.protect(); p != nil || err != nil {
		t.Fatalf("protect(nil) = %v, %v; want nil, nil for the verifier to report", p, err)
	}
}

// The SDK's original verifier call keeps compiling and working on ShamirShare
// values: a consistent share passes and one of a different length fails.
func TestShamirVerifyShareTakesShamirShares(t *testing.T) {
	shares := []*ShamirShare{
		{Index: 1, Threshold: 2, Total: 3, Value: "AQHH2Q=="},
		{Index: 2, Threshold: 2, Total: 3, Value: "AQJUDw=="},
		{Index: 3, Threshold: 2, Total: 3, Value: "AQPDtA=="},
	}
	if err := ShamirVerifyShare(shares[0], shares[1:]); err != nil {
		t.Fatalf("ShamirVerifyShare: %v", err)
	}
	odd := &ShamirShare{Index: 4, Threshold: 2, Total: 3, Value: "AQRhYmM="}
	if err := ShamirVerifyShare(odd, shares); err == nil {
		t.Fatal("ShamirVerifyShare accepted a share of a different length")
	}
	if err := ShamirVerifyShare(nil, shares); err == nil {
		t.Fatal("ShamirVerifyShare accepted a nil share")
	}
}
