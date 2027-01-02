package refvalue

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/go-cose"
)

// TestMeasurement_HasOtherValues: a measurement says that its signer stated
// something the Measurement and Environment fields do not carry, also when it
// stands under a map key the CoMID decoder does not know.
func TestMeasurement_HasOtherValues(t *testing.T) {
	first := func(set func(*comid.Measurement)) func(*comid.Comid) {
		return func(c *comid.Comid) { set(&(*c.Triples.ReferenceValues)[0].Measurements[0]) }
	}
	for name, tc := range map[string]struct {
		edit func(*comid.Comid)
		// raw edits the encoded reference value: its environment and its
		// first measurement.
		raw  func(env, meas map[any]any)
		want bool
	}{
		"digests and an SVN":         {},
		"a raw value":                {edit: first(func(m *comid.Measurement) { m.SetRawValueBytes([]byte{1}, nil) })},
		"a raw value mask":           {edit: first(func(m *comid.Measurement) { m.SetRawValueBytes([]byte{1}, []byte{1}) }), want: true},
		"a serial number":            {edit: first(func(m *comid.Measurement) { m.SetSerialNumber("A1") }), want: true},
		"an unknown value":           {raw: func(_, meas map[any]any) { meas[uint64(1)].(map[any]any)[uint64(99)] = "made up" }, want: true},
		"an unknown measurement key": {raw: func(_, meas map[any]any) { meas[uint64(99)] = "made up" }, want: true},
		"an unknown selector":        {raw: func(env, _ map[any]any) { env[uint64(99)] = "made up" }, want: true},
		"an unknown class selector":  {raw: func(env, _ map[any]any) { env[uint64(0)].(map[any]any)[uint64(99)] = "made up" }, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := buildCoMID(t)
			if tc.edit != nil {
				tc.edit(&c)
			}
			body, err := c.ToCBOR()
			if err != nil {
				t.Fatalf("comid cbor: %v", err)
			}
			if tc.raw != nil {
				var top map[any]any
				if err := cbor.Unmarshal(body, &top); err != nil {
					t.Fatalf("comid decode: %v", err)
				}
				rv := top[uint64(4)].(map[any]any)[uint64(0)].([]any)[0].([]any)
				tc.raw(rv[0].(map[any]any), rv[1].([]any)[0].(map[any]any))
				if body, err = cbor.Marshal(top); err != nil {
					t.Fatalf("comid encode: %v", err)
				}
			}
			u := corim.NewUnsignedCorim().SetID("other-values-1")
			u.Tags = append(u.Tags, corim.Tag(append(bytes.Clone(corim.ComidTag), body...)))
			payload, err := u.ToCBOR()
			if err != nil {
				t.Fatalf("unsigned corim cbor: %v", err)
			}
			key := newKey(t, elliptic.P256())
			signed, err := Sign(context.Background(), payload, key, cose.AlgorithmES256, testSignerName)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			m, err := VerifySigned(signed, VerifyOptions{PublicKey: key.Public(), Now: fixedNow})
			if err != nil {
				t.Fatalf("VerifySigned: %v", err)
			}
			if got := m.ReferenceValues[0].Measurements[0].HasOtherValues(); got != tc.want {
				t.Errorf("HasOtherValues = %v, want %v", got, tc.want)
			}
		})
	}
}
