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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/placement"
)

const (
	placementKeyID = "provider-key-1"
	placementZone  = "us-west1-a"
)

var placementNonce = []byte("placement-appraisal-nonce")

// placementWorld is a rootClassWorld with a hardware-rooted attestation key,
// whose Appraiser holds the public half of providerKey as Google's.
type placementWorld struct {
	*rootClassWorld
	providerKey *rsa.PrivateKey
	ekPEM       []byte
}

func newPlacementWorld(t *testing.T) *placementWorld {
	t.Helper()
	w := &placementWorld{rootClassWorld: newRootClassWorld(t), providerKey: newProviderKey(t)}
	ek := issueEK(t, w.manufacturer, false)
	w.akNamingEK(t, ek, false)
	w.ekPEM = pemOf(ek)
	WithPlacementKeys(providerKeys(t, w.providerKey, time.Now().Add(time.Hour)))(w.app)
	return w
}

func newProviderKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// providerKeys is a cache holding key as Google's until expires.
func providerKeys(t *testing.T, key *rsa.PrivateKey, expires time.Time) *placement.Keys {
	t.Helper()
	published, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: key.Public(), KeyID: placementKeyID, Algorithm: "RS256", Use: "sig"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	keys := placement.NewKeys()
	if err := keys.Put(placement.ProviderGCP, published, expires); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return keys
}

// gcpDocument is an instance identity token for nonce signed by key.
func gcpDocument(t *testing.T, key *rsa.PrivateKey, nonce []byte) *placement.Document {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"iss":    "https://accounts.google.com",
		"iat":    time.Now().Unix(),
		"exp":    time.Now().Add(time.Hour).Unix(),
		"aud":    "xkms-placement:" + base64.RawURLEncoding.EncodeToString(nonce),
		"google": map[string]any{"compute_engine": map[string]any{"zone": placementZone}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: placementKeyID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return &placement.Document{Provider: placement.ProviderGCP, Document: []byte(token)}
}

func documentBinding(t *testing.T, hash string, nonce []byte, doc *placement.Document) []byte {
	t.Helper()
	binding, err := placement.Binding(hash, nonce, doc.Document)
	if err != nil {
		t.Fatalf("Binding: %v", err)
	}
	return binding
}

// request is evidence whose genuine quote carries qualifying, sent with doc.
func (w *placementWorld) request(t *testing.T, qualifying []byte, doc *placement.Document) *AppraiseQuoteRequest {
	t.Helper()
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, qualifying)
	if err != nil {
		t.Fatal(err)
	}
	return &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		EKCertificatePEM: w.ekPEM,
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            placementNonce,
		PCRs:             w.pcrs,
		ReferenceValues:  "golden",
		ProviderDocument: doc,
	}
}

// boundRequest is request with a quote bound to doc.
func (w *placementWorld) boundRequest(t *testing.T, doc *placement.Document) *AppraiseQuoteRequest {
	t.Helper()
	return w.request(t, documentBinding(t, "SHA-256", placementNonce, doc), doc)
}

func (w *placementWorld) result(t *testing.T, req *AppraiseQuoteRequest) *AttestationResult {
	t.Helper()
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	return result
}

// requirePlacementRefused requires a placement with outcome, a detail naming why, and
// no claim.
func requirePlacementRefused(t *testing.T, p *Placement, outcome AppraisalOutcome, why string) {
	t.Helper()
	if p == nil {
		t.Fatal("the result does not say what became of the document")
	}
	if p.Outcome != outcome || !strings.Contains(p.Detail, why) {
		t.Errorf("placement = %+v, want outcome %s with a detail naming %q", *p, outcome, why)
	}
	if claimless := (Placement{Outcome: p.Outcome, Detail: p.Detail}); *p != claimless {
		t.Errorf("a refused document yields claims: %+v", *p)
	}
}

func TestAppraiseQuote_PlacementFromVerifiedDocument(t *testing.T) {
	w := newPlacementWorld(t)
	doc := gcpDocument(t, w.providerKey, placementNonce)

	result := w.result(t, w.boundRequest(t, doc))
	if !result.Verified {
		t.Fatalf("the quote bound to the document did not verify: %+v", result.Checks)
	}
	want := Placement{Outcome: AppraisalPass, InfrastructureProvider: "gcp", Zone: placementZone}
	if result.Placement == nil || *result.Placement != want {
		t.Fatalf("placement = %+v, want %+v", result.Placement, want)
	}

	// A claim the document does not state is absent, not empty.
	encoded, err := json.Marshal(result.Placement)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(encoded), `{"outcome":"pass","infrastructure_provider":"gcp","zone":"us-west1-a"}`; got != want {
		t.Errorf("placement JSON = %s, want %s", got, want)
	}

	if result := w.result(t, w.request(t, placementNonce, nil)); !result.Verified || result.Placement != nil {
		t.Errorf("without a document: verified = %v, placement = %+v; want verified and none", result.Verified, result.Placement)
	}
}

// The binding follows the quoted bank, as the attested key release's does.
func TestAppraiseQuote_PlacementBindingFollowsBank(t *testing.T) {
	w := newPlacementWorld(t)
	doc := gcpDocument(t, w.providerKey, placementNonce)
	pcrs := map[uint32][]byte{7: make([]byte, 48)}
	for hash, want := range map[string]AppraisalOutcome{"SHA-384": AppraisalPass, "SHA-256": AppraisalForged} {
		quote, err := appraisaltest.SignQuoteBank(w.ak, crypto.SHA384, pcrs, documentBinding(t, hash, placementNonce, doc))
		if err != nil {
			t.Fatal(err)
		}
		req := w.request(t, placementNonce, doc)
		req.Quote, req.Signature, req.PCRs = quote.Attest, quote.Signature, pcrs
		if got := outcomeOf(w.result(t, req), AppraisalCheckQuote); got != want {
			t.Errorf("a SHA-384 bank quote bound with %s: quote check = %s, want %s", hash, got, want)
		}
	}
}

func TestAppraiseQuote_PlacementLeavesHardwareResultUnchanged(t *testing.T) {
	w := newPlacementWorld(t)
	valid := gcpDocument(t, w.providerKey, placementNonce)
	forged := gcpDocument(t, newProviderKey(t), placementNonce)

	altered := map[uint32][]byte{}
	for idx := range w.pcrs {
		altered[idx] = make([]byte, 32)
	}
	for name, pcrs := range map[string]map[uint32][]byte{"verified": w.pcrs, "refused": altered} {
		t.Run(name, func(t *testing.T) {
			w.pcrs = pcrs
			plain := w.result(t, w.request(t, placementNonce, nil))
			if plain.Verified != (name == "verified") || plain.RootClass != claims.RootHardwareRooted {
				t.Fatalf("without a document: verified = %v, root class = %q", plain.Verified, plain.RootClass)
			}
			for _, tt := range []struct {
				name string
				doc  *placement.Document
				want AppraisalOutcome
			}{{"valid", valid, AppraisalPass}, {"forged", forged, AppraisalForged}} {
				got := w.result(t, w.boundRequest(t, tt.doc))
				if got.Placement == nil || got.Placement.Outcome != tt.want {
					t.Fatalf("%s document: placement = %+v, want outcome %s", tt.name, got.Placement, tt.want)
				}
				if got.Verified != plain.Verified || got.CryptographicFailure != plain.CryptographicFailure {
					t.Errorf("%s document: verdict = %v/%v, want %v/%v", tt.name, got.Verified, got.CryptographicFailure, plain.Verified, plain.CryptographicFailure)
				}
				if got.PlatformClass != plain.PlatformClass || got.RootClass != plain.RootClass {
					t.Errorf("%s document: classes = %q/%q, want %q/%q", tt.name, got.PlatformClass, got.RootClass, plain.PlatformClass, plain.RootClass)
				}
				if !reflect.DeepEqual(got.Checks, plain.Checks) {
					t.Errorf("%s document: checks = %+v, want %+v", tt.name, got.Checks, plain.Checks)
				}
			}
		})
	}
}

func TestAppraiseQuote_NoPlacementWithoutVerifiedQuote(t *testing.T) {
	w := newPlacementWorld(t)
	doc := gcpDocument(t, w.providerKey, placementNonce)
	for name, mutate := range map[string]func(*AppraiseQuoteRequest){
		"forged signature":     func(r *AppraiseQuoteRequest) { r.Signature[len(r.Signature)-1] ^= 0xff },
		"malformed quote":      func(r *AppraiseQuoteRequest) { r.Quote = []byte("not a quote") },
		"absent quote":         func(r *AppraiseQuoteRequest) { r.Quote = nil },
		"absent signature":     func(r *AppraiseQuoteRequest) { r.Signature = nil },
		"absent nonce":         func(r *AppraiseQuoteRequest) { r.Nonce = nil },
		"no attestation key":   func(r *AppraiseQuoteRequest) { r.AKCertificatePEM = nil },
		"register out of bank": func(r *AppraiseQuoteRequest) { r.PCRs = map[uint32][]byte{maxQuotedPCRs: {1}} },
	} {
		t.Run(name, func(t *testing.T) {
			req := w.boundRequest(t, doc)
			mutate(req)
			result := w.result(t, req)
			if result.Verified {
				t.Error("the appraisal verified")
			}
			requirePlacementRefused(t, result.Placement, AppraisalAbsent, "no verified quote")
		})
	}
}

// The provider signed the document for another appraisal's nonce; the quote
// is bound to it under this one's.
func TestAppraiseQuote_DocumentForOtherNonceRefused(t *testing.T) {
	w := newPlacementWorld(t)
	result := w.result(t, w.boundRequest(t, gcpDocument(t, w.providerKey, []byte("another appraisal's nonce"))))
	if !result.Verified {
		t.Errorf("the refused document changed the verdict: %+v", result.Checks)
	}
	requirePlacementRefused(t, result.Placement, AppraisalForged, placement.ErrNonceMismatch.Error())
}

// A genuine document the quote does not carry is refused: one swapped in for
// the bound document, and one beside a quote over the plain nonce.
func TestAppraiseQuote_DocumentNotInTheQuoteRefused(t *testing.T) {
	w := newPlacementWorld(t)
	doc := gcpDocument(t, w.providerKey, placementNonce)
	bound := gcpDocument(t, newProviderKey(t), placementNonce)
	for name, qualifying := range map[string][]byte{
		"other document bound": documentBinding(t, "SHA-256", placementNonce, bound),
		"plain nonce":          placementNonce,
	} {
		t.Run(name, func(t *testing.T) {
			result := w.result(t, w.request(t, qualifying, doc))
			if got := outcomeOf(result, AppraisalCheckQuote); got != AppraisalForged {
				t.Errorf("quote check = %s, want %s", got, AppraisalForged)
			}
			requirePlacementRefused(t, result.Placement, AppraisalAbsent, "no verified quote")
		})
	}
	// Without the document sent, the quote does not answer the nonce.
	if result := w.result(t, w.request(t, documentBinding(t, "SHA-256", placementNonce, doc), nil)); result.Verified {
		t.Error("a quote bound to a document verified without it")
	}
}

// A document no binding exists for never falls back to the plain nonce.
func TestAppraiseQuote_UnbindableDocumentRefused(t *testing.T) {
	w := newPlacementWorld(t)
	for name, document := range map[string][]byte{"empty": nil, "oversized": make([]byte, 64<<10+1)} {
		t.Run(name, func(t *testing.T) {
			doc := &placement.Document{Provider: placement.ProviderGCP, Document: document}
			result := w.result(t, w.request(t, placementNonce, doc))
			if got := outcomeOf(result, AppraisalCheckQuote); got != AppraisalAbsent {
				t.Errorf("quote check = %s, want %s", got, AppraisalAbsent)
			}
			if result.Verified || result.CryptographicFailure {
				t.Errorf("verdict = %v/%v, want false/false", result.Verified, result.CryptographicFailure)
			}
			requirePlacementRefused(t, result.Placement, AppraisalAbsent, "no verified quote")
		})
	}
}

// A document no binding exists for hides no other failure of the quote: each
// keeps the class it has without a document.
func TestAppraiseQuote_UnbindableDocumentHidesNoForgery(t *testing.T) {
	w := newPlacementWorld(t)
	for document, content := range map[string][]byte{"empty": nil, "oversized": make([]byte, 64<<10+1)} {
		for failure, tt := range map[string]struct {
			qualifying []byte
			mutate     func(*AppraiseQuoteRequest)
			want       AppraisalOutcome
		}{
			"forged signature":                     {placementNonce, func(r *AppraiseQuoteRequest) { r.Signature[len(r.Signature)-1] ^= 0xff }, AppraisalForged},
			"forged signature, no qualifying data": {nil, func(r *AppraiseQuoteRequest) { r.Signature[len(r.Signature)-1] ^= 0xff }, AppraisalForged},
			"altered register": {placementNonce, func(r *AppraiseQuoteRequest) {
				altered := map[uint32][]byte{}
				for idx := range r.PCRs {
					altered[idx] = make([]byte, 32)
				}
				r.PCRs = altered
			}, AppraisalForged},
			"malformed quote":                    {placementNonce, func(r *AppraiseQuoteRequest) { r.Quote = []byte("not a quote") }, AppraisalForged},
			"malformed quote, absent signature":  {placementNonce, func(r *AppraiseQuoteRequest) { r.Quote, r.Signature = []byte("not a quote"), nil }, AppraisalAbsent},
			"forged signature, absent registers": {placementNonce, func(r *AppraiseQuoteRequest) { r.Signature[0] ^= 0xff; r.PCRs = nil }, AppraisalAbsent},
		} {
			t.Run(document+" document, "+failure, func(t *testing.T) {
				req := w.request(t, tt.qualifying, &placement.Document{Provider: placement.ProviderGCP, Document: content})
				tt.mutate(req)
				result := w.result(t, req)
				if got := outcomeOf(result, AppraisalCheckQuote); got != tt.want {
					t.Errorf("quote check = %s, want %s", got, tt.want)
				}
				if result.Verified || result.CryptographicFailure != (tt.want == AppraisalForged) {
					t.Errorf("verdict = %v/%v, want false/%v", result.Verified, result.CryptographicFailure, tt.want == AppraisalForged)
				}
				requirePlacementRefused(t, result.Placement, AppraisalAbsent, "no verified quote")

				req.ProviderDocument = nil
				if got := outcomeOf(w.result(t, req), AppraisalCheckQuote); got != tt.want {
					t.Errorf("without the document: quote check = %s, want %s", got, tt.want)
				}
			})
		}
	}
}

func TestAppraiseQuote_DocumentWithoutKeysRefused(t *testing.T) {
	w := newPlacementWorld(t)
	doc := gcpDocument(t, w.providerKey, placementNonce)
	other := gcpDocument(t, w.providerKey, placementNonce)
	other.Provider = placement.ProviderAWS
	for _, tt := range []struct {
		name string
		keys *placement.Keys
		doc  *placement.Document
		why  error
	}{
		{"not configured", nil, doc, placement.ErrKeysUnavailable},
		{"not configured, provider without a verifier", nil, other, placement.ErrKeysUnavailable},
		{"none held", placement.NewKeys(), doc, placement.ErrKeysUnavailable},
		{"expired", providerKeys(t, w.providerKey, time.Now().Add(-time.Minute)), doc, placement.ErrKeysUnavailable},
		{"provider without a verifier", placement.NewKeys(), other, placement.ErrUnknownProvider},
	} {
		t.Run(tt.name, func(t *testing.T) {
			WithPlacementKeys(tt.keys)(w.app)
			result := w.result(t, w.boundRequest(t, tt.doc))
			if !result.Verified {
				t.Errorf("the refused document changed the verdict: %+v", result.Checks)
			}
			requirePlacementRefused(t, result.Placement, AppraisalAbsent, tt.why.Error())
		})
	}
}

// Every claim a result states is one the registry lets a signer vouch for,
// and a claim the registry refuses is not stated.
func TestAppraiseQuote_PlacementClaimsPassRegistry(t *testing.T) {
	w := newPlacementWorld(t)
	result := w.result(t, w.boundRequest(t, gcpDocument(t, w.providerKey, placementNonce)))
	encoded, err := json.Marshal(result.Placement)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]string
	if err := json.Unmarshal(encoded, &members); err != nil {
		t.Fatal(err)
	}
	delete(members, "outcome")
	if len(members) == 0 {
		t.Fatal("the verified document yields no claim")
	}
	for name := range members {
		if err := claims.Check(name, claims.ClassEndorsed); err != nil {
			t.Errorf("Check(%s, endorsed) = %v", name, err)
		}
	}

	stated := placement.Claims{InfrastructureProvider: placement.ProviderGCP, Region: "us-west1", Zone: placementZone, InstanceFamily: "n2"}
	var checked []string
	full := endorsedPlacement(stated, func(name string, class claims.Class) error {
		if class != claims.ClassEndorsed {
			t.Errorf("claim %s is checked as %s, want %s", name, class, claims.ClassEndorsed)
		}
		checked = append(checked, name)
		return claims.Check(name, class)
	})
	if want := []string{"infrastructure_provider", "region", "zone", "instance_family"}; !reflect.DeepEqual(checked, want) {
		t.Errorf("claims checked = %v, want %v", checked, want)
	}
	if want := (Placement{Outcome: AppraisalPass, InfrastructureProvider: "gcp", Region: "us-west1", Zone: placementZone, InstanceFamily: "n2"}); *full != want {
		t.Errorf("placement = %+v, want %+v", *full, want)
	}
	for _, refused := range checked {
		requirePlacementRefused(t, endorsedPlacement(stated, func(name string, _ claims.Class) error {
			if name == refused {
				return errors.New("not a registered claim")
			}
			return nil
		}), AppraisalAbsent, "claim "+refused+": not a registered claim")
	}
}

// A refusal can quote the request; the stored detail stays bounded.
func TestAppraiseQuote_PlacementDetailBounded(t *testing.T) {
	w := newPlacementWorld(t)
	doc := gcpDocument(t, w.providerKey, placementNonce)
	doc.Provider = placement.Provider(strings.Repeat("é", 4096))
	result := w.result(t, w.boundRequest(t, doc))
	requirePlacementRefused(t, result.Placement, AppraisalAbsent, placement.ErrUnknownProvider.Error())
	if got := len(result.Placement.Detail); got > maxPlacementDetail+len("...") {
		t.Errorf("detail is %d bytes, want at most %d", got, maxPlacementDetail+len("..."))
	}
}
