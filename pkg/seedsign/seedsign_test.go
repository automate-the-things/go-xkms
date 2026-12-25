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

package seedsign

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestKeyRef_RoundTrip(t *testing.T) {
	for _, ref := range []KeyRef{{ID: "seed", Version: 1}, {ID: "team@corp/seed", Version: 4294967295}, {ID: "s"}} {
		got, err := ParseKeyRef(ref.String())
		if err != nil || got != ref {
			t.Errorf("ParseKeyRef(%q) = %v, %v", ref.String(), got, err)
		}
	}
	for _, bad := range []string{"", "seed", "@1", "seed@", "seed@01", "seed@+1", "seed@-1", "seed@4294967296", "seed@x"} {
		if _, err := ParseKeyRef(bad); !errors.Is(err, ErrInvalidKeyRef) {
			t.Errorf("ParseKeyRef(%q) = %v, want ErrInvalidKeyRef", bad, err)
		}
	}
}

func TestEnvelope_WireForm(t *testing.T) {
	env := &Envelope{
		PayloadType: PayloadType,
		Payload:     []byte("{}"),
		Signatures:  []Signature{{KeyID: "seed@1", Sig: []byte{1, 2, 3}}},
	}
	got, err := Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"payloadType":"application/vnd.qrdb.firstboot-seed+json","payload":"e30=","signatures":[{"keyid":"seed@1","sig":"AQID"}]}`
	if string(got) != want {
		t.Errorf("wire form\n got %s\nwant %s", got, want)
	}
	back, err := Unmarshal(got)
	if err != nil || string(back.Payload) != "{}" || back.Signatures[0].KeyID != "seed@1" {
		t.Errorf("Unmarshal = %+v, %v", back, err)
	}
}

func TestEnvelope_Refusals(t *testing.T) {
	sigs := []Signature{{KeyID: "seed@1", Sig: []byte{1}}}
	for name, env := range map[string]*Envelope{
		"nil":           nil,
		"payload type":  {PayloadType: "application/vnd.in-toto+json", Payload: []byte("{}"), Signatures: sigs},
		"no payload":    {PayloadType: PayloadType, Signatures: sigs},
		"no signatures": {PayloadType: PayloadType, Payload: []byte("{}")},
	} {
		if _, err := Marshal(env); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s: Marshal = %v, want ErrInvalidEnvelope", name, err)
		}
		data, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Unmarshal(data); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s: Unmarshal = %v, want ErrInvalidEnvelope", name, err)
		}
	}
	if _, err := Unmarshal([]byte("{")); !errors.Is(err, ErrInvalidEnvelope) {
		t.Errorf("truncated: %v, want ErrInvalidEnvelope", err)
	}
}

func TestDocumentFields_Refusals(t *testing.T) {
	for document, want := range map[string]error{
		"":                       ErrInvalidDocument,
		"[]":                     ErrInvalidDocument,
		`{"version":1`:           ErrInvalidDocument,
		`{"version":}`:           ErrInvalidDocument,
		`{"version":1,`:          ErrInvalidDocument,
		`{} {}`:                  ErrInvalidDocument,
		`{"a":1,"a":2}`:          ErrInvalidDocument,
		`{"signature_scheme":1}`: ErrSchemeMismatch,
		`{"signature_scheme":"ECDSA-SHA384","Signature_Scheme":"Ed25519"}`: ErrSchemeMismatch,
	} {
		if _, _, err := documentFields([]byte(document)); !errors.Is(err, want) {
			t.Errorf("documentFields(%s) = %v, want %v", document, err, want)
		}
	}
}
