package xkms

import (
	"encoding/base64"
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

	p, err := in.Protect()
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	t.Cleanup(p.Destroy)
	if p.Index != 1 || p.Threshold != 2 || p.Total != 3 {
		t.Fatalf("protected metadata = %d/%d/%d, want 1/2/3", p.Index, p.Threshold, p.Total)
	}

	out, err := ShamirShareFromProtected(p)
	if err != nil {
		t.Fatalf("ShamirShareFromProtected: %v", err)
	}
	if out.Index != in.Index || out.Threshold != in.Threshold || out.Total != in.Total || out.Value != in.Value || out.Metadata["holder"] != "a" {
		t.Fatalf("round trip = %+v, want %+v", out, in)
	}
}

func TestShamirShareNilRefused(t *testing.T) {
	var s *ShamirShare
	if _, err := s.Protect(); err == nil {
		t.Fatal("Protect on a nil share succeeded")
	}
	if _, err := ShamirShareFromProtected(nil); err == nil {
		t.Fatal("ShamirShareFromProtected(nil) succeeded")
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
