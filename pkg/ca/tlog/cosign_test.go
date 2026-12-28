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

package tlog

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/ca/checkpoint"
)

var issuingLog = qrdbsdk.HeadSignerRequest{TenantID: "acme", Database: "system", Log: "issuing"}

func newEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newNoteSigner(t *testing.T, name string, key crypto.Signer) *checkpoint.Signer {
	t.Helper()
	s, err := checkpoint.NewSigner(name, key)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return s
}

func newMLDSASigner(t *testing.T, name string) *checkpoint.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return newNoteSigner(t, name, key)
}

// classicalHead returns a checkpoint of issuingLog as go-qrdb stores it,
// signed by the log's HeadSigner over key, its text, and the provider.
func classicalHead(t *testing.T, key crypto.Signer, typ qrdbsdk.HeadSignatureType) (note, text []byte, p *HeadSignerProvider) {
	t.Helper()
	ca := newTestCA(t, "Acme Issuing CA", key)
	hs := headSignerFor(t, ca, typ, issuingLog.TenantID, issuingLog.Database, issuingLog.Log)
	text = checkpointBody("acme/issuing", 9, bytes.Repeat([]byte{7}, checkpoint.HashSize))
	sig, err := hs.Sign(context.Background(), text)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	line := append(binary.BigEndian.AppendUint32(nil, hs.KeyHash()), sig...)
	note = fmt.Appendf(nil, "%s\n— %s %s\n", text, hs.Name(), base64.StdEncoding.EncodeToString(line))
	return note, text, NewHeadSignerProvider(fixedCA(ca))
}

func headVerifiers(t *testing.T, p *HeadSignerProvider) []*checkpoint.Verifier {
	t.Helper()
	own, err := p.HeadVerifiers(context.Background(), issuingLog)
	if err != nil {
		t.Fatalf("HeadVerifiers: %v", err)
	}
	return own
}

func TestCheckpoint_ExtraMLDSASignature(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for typ, key := range map[qrdbsdk.HeadSignatureType]crypto.Signer{
		qrdbsdk.HeadSignatureEd25519:         newEd25519Key(t),
		qrdbsdk.HeadSignatureECDSAP256SHA256: p256Key,
	} {
		t.Run(fmt.Sprint(typ), func(t *testing.T) {
			note, text, p := classicalHead(t, key, typ)
			before := bytes.Clone(note)
			own, extra := headVerifiers(t, p), newMLDSASigner(t, "acme/pq")

			got, err := AddSignatures(note, own, extra)
			if err != nil {
				t.Fatalf("AddSignatures: %v", err)
			}
			if !bytes.Equal(note, before) || !bytes.HasPrefix(got, before) {
				t.Fatal("the text or the log's own line changed")
			}
			if n := bytes.Count(got[len(before):], []byte("\n")); n != 1 {
				t.Fatalf("%d lines added, want 1", n)
			}
			c, n, err := checkpoint.OpenCheckpointSignedBy(got, own, extra.Verifier())
			if err != nil {
				t.Fatalf("OpenCheckpointSignedBy: %v", err)
			}
			if c.Size != 9 || !bytes.Equal(n.Text, text) {
				t.Fatalf("checkpoint = %+v", c)
			}
			if len(n.Verified) != 2 || n.Verified[0].Name != "acme/system/issuing" || n.Verified[1].Name != "acme/pq" {
				t.Fatalf("verified = %+v, want the log's line and then the extra one", n.Verified)
			}
		})
	}
}

func TestCheckpoint_ExtraSignatureAloneRefused(t *testing.T) {
	_, text, p := classicalHead(t, newEd25519Key(t), qrdbsdk.HeadSignatureEd25519)
	own, extra := headVerifiers(t, p), newMLDSASigner(t, "acme/pq")
	alone, err := checkpoint.Sign(text, extra)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := checkpoint.OpenCheckpointSignedBy(alone, own, extra.Verifier()); !errors.Is(err, checkpoint.ErrSignatureMissing) {
		t.Fatalf("OpenCheckpointSignedBy: err = %v, want ErrSignatureMissing", err)
	}
}

// foreignHead is a checkpoint signed by a key that is not the log's.
func foreignHead(t *testing.T, name string, text []byte) []byte {
	t.Helper()
	note, err := checkpoint.Sign(text, newNoteSigner(t, name, newEd25519Key(t)))
	if err != nil {
		t.Fatal(err)
	}
	return note
}

func TestAddSignatures_Refusals(t *testing.T) {
	key := newEd25519Key(t)
	note, text, p := classicalHead(t, key, qrdbsdk.HeadSignatureEd25519)
	own := headVerifiers(t, p)
	forged := bytes.Replace(note, []byte("\n9\n"), []byte("\n8\n"), 1)
	counted := &countingSigner{Signer: newEd25519Key(t)}
	extra := newNoteSigner(t, "acme/extra", counted)
	present, err := AddSignatures(note, own, extra)
	if err != nil {
		t.Fatal(err)
	}
	full := note
	for i := range checkpoint.MaxSignatures - 1 {
		if full, err = AddSignatures(full, own, newNoteSigner(t, fmt.Sprintf("extra-%d", i), newEd25519Key(t))); err != nil {
			t.Fatalf("line %d: %v", i+2, err)
		}
	}

	cases := map[string]struct {
		note  []byte
		own   []*checkpoint.Verifier
		extra []*checkpoint.Signer
		want  error
	}{
		"signed by another key":    {foreignHead(t, "other", text), own, []*checkpoint.Signer{extra}, checkpoint.ErrSignatureMissing},
		"another key, log's name":  {foreignHead(t, own[0].Name(), text), own, []*checkpoint.Signer{extra}, checkpoint.ErrSignatureMissing},
		"text not the signed one":  {forged, own, []*checkpoint.Signer{extra}, checkpoint.ErrSignatureInvalid},
		"no signature":             {append(bytes.Clone(text), '\n'), own, []*checkpoint.Signer{extra}, checkpoint.ErrMalformedNote},
		"no verifier of the log":   {note, nil, []*checkpoint.Signer{extra}, checkpoint.ErrNoVerifier},
		"no extra signer":          {note, own, nil, checkpoint.ErrNoSigner},
		"nil extra signer":         {note, own, []*checkpoint.Signer{extra, nil}, checkpoint.ErrNoSigner},
		"line already present":     {present, own, []*checkpoint.Signer{extra}, checkpoint.ErrDuplicateSignature},
		"same signer twice":        {note, own, []*checkpoint.Signer{extra, extra}, checkpoint.ErrDuplicateSignature},
		"above the maximum number": {full, own, []*checkpoint.Signer{extra}, checkpoint.ErrTooManySignatures},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			counted.n = 0
			got, err := AddSignatures(tc.note, tc.own, tc.extra...)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if got != nil || counted.n != 0 {
				t.Fatalf("a refused checkpoint was signed %d times", counted.n)
			}
		})
	}

	t.Run("the log's own key", func(t *testing.T) {
		_, err := AddSignatures(note, own, newNoteSigner(t, "another-name", key))
		var own *LogKeyError
		if !errors.As(err, &own) || own.Signer != "another-name" {
			t.Fatalf("err = %v, want LogKeyError", err)
		}
	})
}

type offlineSigner struct{ crypto.Signer }

var errOffline = errors.New("extra key is offline")

func (offlineSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errOffline
}

func TestCosigner(t *testing.T) {
	ctx := context.Background()
	note, _, p := classicalHead(t, newEd25519Key(t), qrdbsdk.HeadSignatureEd25519)
	extra := newMLDSASigner(t, "acme/pq")

	c := &Cosigner{Heads: p, Signers: []*checkpoint.Signer{extra}}
	got, err := c.Cosign(ctx, issuingLog.TenantID, issuingLog.Log, note)
	if err != nil {
		t.Fatalf("Cosign: %v", err)
	}
	if _, n, err := checkpoint.OpenCheckpointSignedBy(got, headVerifiers(t, p), extra.Verifier()); err != nil || len(n.Verified) != 2 {
		t.Fatalf("note %+v, err %v", n, err)
	}

	for name, none := range map[string]*Cosigner{"nil": nil, "no signers": {Heads: p}} {
		if got, err := none.Cosign(ctx, "acme", "issuing", note); err != nil || !bytes.Equal(got, note) {
			t.Fatalf("%s: note changed, err %v", name, err)
		}
	}

	// The key name holds the tenant, the database and the log, so a head does
	// not pass for another log of the same CA.
	refused := map[string]struct {
		c           *Cosigner
		tenant, log string
		want        error
	}{
		"other tenant":   {c, "globex", "issuing", checkpoint.ErrSignatureMissing},
		"other log":      {c, "acme", "external", checkpoint.ErrSignatureMissing},
		"other database": {&Cosigner{Heads: p, Database: "ca", Signers: c.Signers}, "acme", "issuing", checkpoint.ErrSignatureMissing},
		"no log keys":    {&Cosigner{Signers: c.Signers}, "acme", "issuing", checkpoint.ErrNoVerifier},
		"extra key fails": {&Cosigner{Heads: p, Signers: []*checkpoint.Signer{
			extra, newNoteSigner(t, "acme/offline", offlineSigner{newEd25519Key(t)}),
		}}, "acme", "issuing", errOffline},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			got, err := tc.c.Cosign(ctx, tc.tenant, tc.log, note)
			if !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("note %q, err %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestHeadVerifiers_Refusals(t *testing.T) {
	ctx := context.Background()
	_, _, p := classicalHead(t, newEd25519Key(t), qrdbsdk.HeadSignatureEd25519)
	if _, err := p.HeadVerifiers(ctx, qrdbsdk.HeadSignerRequest{Database: "system", Log: "a/b"}); err == nil {
		t.Fatal("a log name with a slash was accepted")
	}
	offline := NewHeadSignerProvider(func(context.Context) (CA, error) { return nil, errOffline })
	if _, err := offline.HeadVerifiers(ctx, issuingLog); !errors.Is(err, errOffline) {
		t.Fatalf("err = %v, want the CA's error", err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHeadSignerProvider(fixedCA(newTestCA(t, "P-384 CA", p384Key))).HeadVerifiers(ctx, issuingLog); err == nil {
		t.Fatal("a CA key that signs no heads was accepted")
	}
}
