// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package testutil

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
)

// FakeACMEDirectory is a minimal, in-process ACME v2 directory server used
// to drive golang.org/x/crypto/acme.Client-based flows (order creation,
// authorization, challenge acceptance, and finalization) end to end without
// implementing any CA business logic: every authorization offers
// ChallengeTypes, accepting any one of them marks the order ready, and
// Finalize returns Certs (DER, leaf-first). The order, its authorization and
// the http-01 validator follow the identifiers the client ordered; when every
// one is a DNS name, finalize refuses a CSR that names anything else.
//
// It holds the client to the protocol as a server does: every request but
// the directory and newNonce is a POST of a flattened JWS whose signature,
// nonce, URL and key are checked (RFC 8555 §6), and an order moves only
// through the states of §7.1.6. It keeps one order, the latest, and only the
// account that made it reaches the order and its resources.
//
// It exists to test client code that must talk to something shaped like a
// real ACME server — including go-xkms's enroll-01 and device-attest-01
// device-identity challenges, whose CSR is a packed TCG-CSR-IDEVID rather
// than a standard PKCS#10 request. Testing an actual CA's issuance and
// TCG-CSR-IDEVID verification logic belongs to pkg/acme/server,
// pkg/acme/challenges and pkg/ca's own tests.
type FakeACMEDirectory struct {
	*httptest.Server

	mu           sync.Mutex
	nonceCounter int64

	// nonces are the nonces handed out and not used yet: a request redeems
	// its nonce once (RFC 8555 §6.5).
	nonces map[string]bool

	challengeTypes []string

	// certs are the certificates an order gets at finalize, unless
	// certsFromCSR is set.
	certs [][]byte

	// accounts holds the public key of every registered account by its URL,
	// the "kid" of the account's requests (RFC 8555 §6.2).
	accounts map[string]*jose.JSONWebKey

	// order is the latest order, nil until the first new-order request.
	order *fakeOrder

	// certsFromCSR, when set with SetCertsFromCSR, overrides certs with
	// certificates computed from the CSR bytes the client submits at
	// finalize time, instead of the fixed bytes passed to
	// NewFakeACMEDirectory. This is what lets a caller mint a certificate
	// whose public key matches material the client only generates at run
	// time -- e.g. an enroll-01 IAK certificate for the TPM simulator's
	// real IAK public key -- which a certs slice fixed before the client
	// even runs cannot do.
	certsFromCSR func(csr []byte) ([][]byte, error)

	// http01Validate, when set with SetHTTP01Validator, runs when the client
	// accepts an http-01 challenge, with the challenge token and the key
	// authorization the registered account must serve for it, the way a real
	// server fetches and compares it (RFC 8555 §8.3): an error makes the
	// challenge, its authorization and the order invalid.
	http01Validate func(identifier, token, keyAuth string) error

	// deviceConfigMAC and deviceConfigTemplate, set with
	// SetDeviceConfiguration, are the one device configuration the order's
	// device-configuration resource answers for; with none set (or another
	// MAC) it answers the noDeviceConfiguration problem.
	deviceConfigMAC      string
	deviceConfigTemplate []byte
}

// FakeIdentifier is an ACME identifier object (RFC 8555 §9.7.7).
// fakeOrder is one order with its authorization and challenges. The
// directory's mutex guards every field that changes after new-order.
type fakeOrder struct {
	// account is the URL of the account that made the order.
	account     string
	identifiers []FakeIdentifier
	status      string
	authzStatus string
	challenges  []fakeChallenge

	// certs is the issued chain (DER, leaf-first) of a valid order.
	certs [][]byte
}

// fakeChallenge is the state of one challenge of an order's authorization;
// err is why an invalid one failed.
type fakeChallenge struct {
	challengeType string
	status        string
	err           *fakeProblem
}

// fakeProblem is an RFC 8555 §6.7 problem: errType is the last part of its
// urn:ietf:params:acme:error type.
type fakeProblem struct {
	status  int
	errType string
	err     error
}

// document is the problem's JSON object.
func (p *fakeProblem) document() map[string]interface{} {
	return map[string]interface{}{
		"type":   "urn:ietf:params:acme:error:" + p.errType,
		"detail": p.err.Error(),
		"status": p.status,
	}
}

// malformed is the 400 problem for a request that breaks the protocol.
func malformed(format string, args ...interface{}) *fakeProblem {
	return &fakeProblem{http.StatusBadRequest, "malformed", fmt.Errorf(format, args...)}
}

// notFound is the 404 problem for a resource the directory does not have.
func notFound(format string, args ...interface{}) *fakeProblem {
	return &fakeProblem{http.StatusNotFound, "malformed", fmt.Errorf(format, args...)}
}

// orderNotReady is the problem for a request that an order in state status
// does not allow.
func orderNotReady(status string) *fakeProblem {
	return &fakeProblem{http.StatusForbidden, "orderNotReady", fmt.Errorf("the order is %s", status)}
}

// signedRequest is a request whose JWS passed verifyRequest.
type signedRequest struct {
	// account is the URL of the account that signed the request, empty when
	// the request carries its key ("jwk") instead of a key identifier.
	account string
	key     *jose.JSONWebKey
	payload []byte
	// challenge is the index in the URL of a request for a challenge.
	challenge string
}

type FakeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// defaultIdentifiers name an order whose new-order request names none.
var defaultIdentifiers = []FakeIdentifier{{Type: "permanent-identifier", Value: "device-under-test"}}

// OrderedIdentifiers returns the identifiers of the latest new-order
// request, so a test can assert what the client ordered.
func (d *FakeACMEDirectory) OrderedIdentifiers() []FakeIdentifier {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.order == nil {
		return append([]FakeIdentifier(nil), defaultIdentifiers...)
	}
	return append([]FakeIdentifier(nil), d.order.identifiers...)
}

// SetCertsFromCSR installs f as the source of finalize/cert response bodies,
// overriding the certs passed to NewFakeACMEDirectory. f receives the raw
// CSR bytes (DER, or a packed TCG-CSR-IDEVID for enroll-01) the client
// submitted to the finalize endpoint and returns the certificate chain
// (leaf-first) to serve back, mirroring NewFakeACMEDirectory's own certs
// convention.
func (d *FakeACMEDirectory) SetCertsFromCSR(f func(csr []byte) ([][]byte, error)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.certsFromCSR = f
}

// NewFakeACMEDirectory starts a FakeACMEDirectory offering challengeTypes on
// every authorization and returning certs (DER-encoded, leaf-first) from
// its single order's finalize/certificate endpoints. The server is closed
// automatically when t finishes.
func NewFakeACMEDirectory(t *testing.T, challengeTypes []string, certs [][]byte) *FakeACMEDirectory {
	t.Helper()
	d := newFakeACMEDirectory(challengeTypes, certs)
	d.Start()
	t.Cleanup(d.Close)
	return d
}

// NewFakeACMEDirectoryTLS is NewFakeACMEDirectory served over HTTPS with
// tlsConfig (its certificate chain and versions), for clients that refuse
// a plain-HTTP directory, such as pkg/acme/client with RequireHTTPS.
func NewFakeACMEDirectoryTLS(t *testing.T, challengeTypes []string, certs [][]byte, tlsConfig *tls.Config) *FakeACMEDirectory {
	t.Helper()
	d := newFakeACMEDirectory(challengeTypes, certs)
	d.TLS = tlsConfig
	d.StartTLS()
	t.Cleanup(d.Close)
	return d
}

// newFakeACMEDirectory builds the unstarted server with its routes.
func newFakeACMEDirectory(challengeTypes []string, certs [][]byte) *FakeACMEDirectory {
	d := &FakeACMEDirectory{
		challengeTypes: challengeTypes,
		certs:          certs,
		nonces:         make(map[string]bool),
		accounts:       make(map[string]*jose.JSONWebKey),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", d.handleDirectory)
	mux.HandleFunc("/new-nonce", d.handleNewNonce)
	mux.HandleFunc("/new-account", d.signed(d.handleNewAccount))
	mux.HandleFunc("/new-order", d.byAccount(d.handleNewOrder))
	mux.HandleFunc("/order/1", d.orderResource(d.postAsGet(d.handleOrder)))
	mux.HandleFunc("/order/1/device-configuration", d.orderResource(d.handleDeviceConfiguration))
	mux.HandleFunc("/authz/1", d.orderResource(d.postAsGet(d.handleAuthz)))
	mux.HandleFunc("/challenge/{index}", d.orderResource(d.handleChallenge))
	mux.HandleFunc("/finalize/1", d.orderResource(d.handleFinalize))
	mux.HandleFunc("/cert/1", d.orderResource(d.postAsGet(d.handleCert)))
	mux.HandleFunc("/revoke-cert", d.signed(d.handleRevokeCert))

	d.Server = httptest.NewUnstartedServer(mux)
	return d
}

// DirectoryURL returns the URL client.Config.DirectoryURL expects.
func (d *FakeACMEDirectory) DirectoryURL() string {
	return d.URL + "/directory"
}

// SetHTTP01Validator makes an accepted http-01 challenge valid only when fn
// returns nil for the value of the ordered identifier the server fetches
// from, its token and keyAuth, the complete key authorization
// "<token>.<thumbprint>" of the account key the client registered (RFC 8555
// §8.1, RFC 7638), so a test can require the client to serve exactly what a
// real server compares (RFC 8555 §8.3).
func (d *FakeACMEDirectory) SetHTTP01Validator(fn func(identifier, token, keyAuth string) error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.http01Validate = fn
}

func (d *FakeACMEDirectory) nextNonce() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nonceCounter++
	nonce := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("fake-nonce-%d-%d", d.nonceCounter, time.Now().UnixNano())))
	d.nonces[nonce] = true
	return nonce
}

// redeemNonce reports whether nonce was handed out and not used before, and
// uses it up.
func (d *FakeACMEDirectory) redeemNonce(nonce string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	ok := d.nonces[nonce]
	delete(d.nonces, nonce)
	return ok
}

func (d *FakeACMEDirectory) setHeaders(w http.ResponseWriter) {
	w.Header().Set("Replay-Nonce", d.nextNonce())
	w.Header().Set("Content-Type", "application/json")
}

// encodeJSON writes v to w as JSON. The literal maps this fake writes never
// fail to encode in practice, but a caller debugging a flaky test deserves to
// know if that assumption is ever wrong rather than have the failure vanish.
func (d *FakeACMEDirectory) encodeJSON(w http.ResponseWriter, v interface{}) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("testutil: FakeACMEDirectory failed to encode JSON response: %v", err)
	}
}

func (d *FakeACMEDirectory) handleDirectory(w http.ResponseWriter, _ *http.Request) {
	d.setHeaders(w)
	d.encodeJSON(w, map[string]interface{}{
		"newNonce":   d.URL + "/new-nonce",
		"newAccount": d.URL + "/new-account",
		"newOrder":   d.URL + "/new-order",
		"revokeCert": d.URL + "/revoke-cert",
		"keyChange":  d.URL + "/key-change",
		"meta": map[string]interface{}{
			"termsOfService":          "https://example.com/terms",
			"externalAccountRequired": false,
		},
	})
}

func (d *FakeACMEDirectory) handleNewNonce(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Replay-Nonce", d.nextNonce())
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// requestAlgorithms are the JWS algorithms a request may be signed with: no
// MAC and not "none" (RFC 8555 §6.2).
var requestAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
}

// verifyRequest checks r the way a server checks every request but those for
// the directory and a nonce (RFC 8555 §6.2 to §6.5): a POST of a flattened
// JWS, under an unused nonce of this directory, for the URL it is sent to,
// signed by the key it names. That key is the registered account's when the
// request has a "kid", and the request's own when it has a "jwk".
func (d *FakeACMEDirectory) verifyRequest(r *http.Request) (*signedRequest, *fakeProblem) {
	if r.Method != http.MethodPost {
		return nil, &fakeProblem{http.StatusMethodNotAllowed, "malformed", fmt.Errorf("method %s, want POST", r.Method)}
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/jose+json" {
		return nil, &fakeProblem{http.StatusUnsupportedMediaType, "malformed",
			fmt.Errorf("content type %q, want application/jose+json", r.Header.Get("Content-Type"))}
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, malformed("read request: %w", err)
	}

	// go-jose also takes the general serialization and an unprotected
	// header, which RFC 8555 §6.2 rules out.
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, malformed("request is no JSON object: %w", err)
	}
	for _, member := range []string{"signatures", "header"} {
		if _, ok := envelope[member]; ok {
			return nil, malformed("JWS has a %q member", member)
		}
	}
	jws, err := jose.ParseSignedJSON(string(body), requestAlgorithms)
	if err != nil {
		return nil, malformed("parse JWS: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, malformed("JWS has %d signatures, want 1", len(jws.Signatures))
	}
	header := jws.Signatures[0].Protected

	if !d.redeemNonce(header.Nonce) {
		return nil, &fakeProblem{http.StatusBadRequest, "badNonce", fmt.Errorf("nonce %q is unknown or used", header.Nonce)}
	}
	if got, want := header.ExtraHeaders["url"], d.URL+r.URL.Path; got != want {
		return nil, &fakeProblem{http.StatusForbidden, "unauthorized", fmt.Errorf("JWS url %v, request URL %s", got, want)}
	}

	key := header.JSONWebKey
	if (key == nil) == (header.KeyID == "") {
		return nil, malformed("JWS must have exactly one of jwk and kid")
	}
	if key == nil {
		d.mu.Lock()
		key = d.accounts[header.KeyID]
		d.mu.Unlock()
		if key == nil {
			return nil, &fakeProblem{http.StatusBadRequest, "accountDoesNotExist", fmt.Errorf("no account %q", header.KeyID)}
		}
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, malformed("JWS signature: %w", err)
	}
	return &signedRequest{account: header.KeyID, key: key, payload: payload, challenge: r.PathValue("index")}, nil
}

// signed passes h only requests that verifyRequest accepts.
func (d *FakeACMEDirectory) signed(h func(http.ResponseWriter, *signedRequest)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, problem := d.verifyRequest(r)
		if problem != nil {
			d.problem(w, problem)
			return
		}
		h(w, req)
	}
}

// byAccount passes h only requests a registered account signed under its key
// identifier, which every resource but newAccount and revokeCert requires
// (RFC 8555 §6.2).
func (d *FakeACMEDirectory) byAccount(h func(http.ResponseWriter, *signedRequest)) http.HandlerFunc {
	return d.signed(func(w http.ResponseWriter, req *signedRequest) {
		if req.account == "" {
			d.problem(w, malformed("JWS has a jwk, want the account's kid"))
			return
		}
		h(w, req)
	})
}

// orderHandler answers a request for a resource of order.
type orderHandler func(w http.ResponseWriter, order *fakeOrder, req *signedRequest)

// orderResource passes h the latest order when the account that made it
// signed the request; for any other account, and before the first order, the
// resource is not found.
func (d *FakeACMEDirectory) orderResource(h orderHandler) http.HandlerFunc {
	return d.byAccount(func(w http.ResponseWriter, req *signedRequest) {
		d.mu.Lock()
		order := d.order
		d.mu.Unlock()
		if order == nil || order.account != req.account {
			d.problem(w, notFound("account %s has no such order", req.account))
			return
		}
		h(w, order, req)
	})
}

// postAsGet makes h answer POST-as-GET requests only: their payload is empty
// (RFC 8555 §6.3).
func (d *FakeACMEDirectory) postAsGet(h orderHandler) orderHandler {
	return func(w http.ResponseWriter, order *fakeOrder, req *signedRequest) {
		if len(req.payload) != 0 {
			d.problem(w, malformed("POST-as-GET with a payload"))
			return
		}
		h(w, order, req)
	}
}

// handleNewAccount implements RFC 8555 §7.3's newAccount semantics for the
// two request shapes golang.org/x/crypto/acme sends, distinguished by the
// account key's JWK (every newAccount request is JWK-signed — there is no
// KID yet):
//
//   - A registration request (Client.Register): the first request for a
//     given key gets 201 Created with a fresh account; a repeat request for
//     a key that already completed one gets 200 OK with the existing
//     account, per §7.3.1. The client library turns a 200 here into
//     ErrAccountAlreadyExists after caching the returned account URL as its
//     KID — the idempotent path production code (and go-xkms#988's tests)
//     depends on.
//   - An existing-account lookup (Client.GetReg, payload
//     {"onlyReturnExisting":true}): 200 OK with the existing account if the
//     key is known, otherwise an accountDoesNotExist problem document, per
//     §7.3.1.
func (d *FakeACMEDirectory) handleNewAccount(w http.ResponseWriter, req *signedRequest) {
	if req.account != "" {
		d.problem(w, malformed("newAccount request has a kid, want the account key as jwk"))
		return
	}
	var payload struct {
		OnlyReturnExisting bool `json:"onlyReturnExisting"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		d.problem(w, malformed("newAccount payload: %w", err))
		return
	}

	account, created, err := d.accountFor(req.key, !payload.OnlyReturnExisting)
	if err != nil {
		d.problem(w, malformed("account key: %w", err))
		return
	}
	if account == "" {
		d.problem(w, &fakeProblem{http.StatusNotFound, "accountDoesNotExist", errors.New("no account associated with this key")})
		return
	}

	d.setHeaders(w)
	w.Header().Set("Location", account)
	if created {
		w.WriteHeader(http.StatusCreated)
	}
	d.encodeJSON(w, map[string]interface{}{
		"status":  "valid",
		"contact": []string{"mailto:test@example.com"},
		"orders":  account + "/orders",
	})
}

// accountFor returns the URL of the account registered for key. For a key
// without one it registers an account when create is set, and otherwise
// returns an empty URL.
func (d *FakeACMEDirectory) accountFor(key *jose.JSONWebKey, create bool) (account string, created bool, err error) {
	want, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", false, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for url, known := range d.accounts {
		got, err := known.Thumbprint(crypto.SHA256)
		if err != nil {
			return "", false, err
		}
		if bytes.Equal(got, want) {
			return url, false, nil
		}
	}
	if !create {
		return "", false, nil
	}
	account = fmt.Sprintf("%s/account/%d", d.URL, len(d.accounts)+1)
	d.accounts[account] = key
	return account, true, nil
}

func (d *FakeACMEDirectory) handleNewOrder(w http.ResponseWriter, req *signedRequest) {
	var payload struct {
		Identifiers []FakeIdentifier `json:"identifiers"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		d.problem(w, malformed("newOrder payload: %w", err))
		return
	}
	ids := payload.Identifiers
	if len(ids) == 0 {
		ids = defaultIdentifiers
	}

	order := &fakeOrder{account: req.account, identifiers: ids, status: "pending", authzStatus: "pending"}
	for _, ct := range d.challengeTypes {
		order.challenges = append(order.challenges, fakeChallenge{challengeType: ct, status: "pending"})
	}
	d.mu.Lock()
	d.order = order
	d.mu.Unlock()

	d.setHeaders(w)
	w.Header().Set("Location", d.URL+"/order/1")
	w.WriteHeader(http.StatusCreated)
	d.encodeJSON(w, d.orderObject(order))
}

// orderObject is the JSON object of order (RFC 8555 §7.1.3).
func (d *FakeACMEDirectory) orderObject(order *fakeOrder) map[string]interface{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	object := map[string]interface{}{
		"status":         order.status,
		"expires":        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"identifiers":    order.identifiers,
		"authorizations": []string{d.URL + "/authz/1"},
		"finalize":       d.URL + "/finalize/1",
	}
	if order.status == "valid" {
		object["certificate"] = d.URL + "/cert/1"
	}
	return object
}

func (d *FakeACMEDirectory) handleOrder(w http.ResponseWriter, order *fakeOrder, _ *signedRequest) {
	d.setHeaders(w)
	d.encodeJSON(w, d.orderObject(order))
}

func (d *FakeACMEDirectory) handleAuthz(w http.ResponseWriter, order *fakeOrder, _ *signedRequest) {
	challenges := make([]map[string]interface{}, 0, len(order.challenges))
	for i := range order.challenges {
		challenges = append(challenges, d.challengeObject(order, i))
	}
	d.mu.Lock()
	status := order.authzStatus
	d.mu.Unlock()

	d.setHeaders(w)
	d.encodeJSON(w, map[string]interface{}{
		"status":     status,
		"identifier": order.identifiers[0],
		"challenges": challenges,
		"expires":    time.Now().Add(24 * time.Hour).Format(time.RFC3339),
	})
}

// challengeToken is the token of an order's challenge i.
func challengeToken(i int) string {
	return fmt.Sprintf("fake-token-%d", i+1)
}

// challengeObject is the JSON object of order's challenge i (RFC 8555 §8).
func (d *FakeACMEDirectory) challengeObject(order *fakeOrder, i int) map[string]interface{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	challenge := order.challenges[i]
	object := map[string]interface{}{
		"type":   challenge.challengeType,
		"url":    fmt.Sprintf("%s/challenge/%d", d.URL, i+1),
		"token":  challengeToken(i),
		"status": challenge.status,
	}
	if challenge.err != nil {
		object["error"] = challenge.err.document()
	}
	return object
}

// handleChallenge answers a POST-as-GET with the challenge, and attempts it
// when the request has a payload, the client's response (RFC 8555 §7.5.1).
// A challenge is attempted once, and only while its authorization is
// pending: after that a response changes nothing.
func (d *FakeACMEDirectory) handleChallenge(w http.ResponseWriter, order *fakeOrder, req *signedRequest) {
	n, err := strconv.Atoi(req.challenge)
	if err != nil || n < 1 || n > len(order.challenges) {
		d.problem(w, notFound("no challenge %q", req.challenge))
		return
	}
	i := n - 1
	if len(req.payload) > 0 {
		var response map[string]json.RawMessage
		if err := json.Unmarshal(req.payload, &response); err != nil {
			d.problem(w, malformed("challenge response: %w", err))
			return
		}
		d.attemptChallenge(order, i, req.key)
	}
	d.setHeaders(w)
	d.encodeJSON(w, d.challengeObject(order, i))
}

// attemptChallenge validates order's challenge i for the account key, unless
// it or its authorization is past pending, and moves the challenge, the
// authorization and the order to the state the result gives them (RFC 8555
// §7.1.6).
func (d *FakeACMEDirectory) attemptChallenge(order *fakeOrder, i int, key *jose.JSONWebKey) {
	d.mu.Lock()
	challenge := &order.challenges[i]
	if order.authzStatus != "pending" || challenge.status != "pending" {
		d.mu.Unlock()
		return
	}
	challenge.status = "processing"
	validate := d.http01Validate
	d.mu.Unlock()

	// The validator runs outside the lock: it calls back into the client,
	// which may poll this directory while it answers.
	var err error
	if challenge.challengeType == "http-01" && validate != nil {
		var thumbprint []byte
		if thumbprint, err = key.Thumbprint(crypto.SHA256); err == nil {
			token := challengeToken(i)
			err = validate(order.identifiers[0].Value, token, token+"."+base64.RawURLEncoding.EncodeToString(thumbprint))
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		challenge.status = "invalid"
		challenge.err = &fakeProblem{http.StatusForbidden, "incorrectResponse", err}
		order.authzStatus = "invalid"
		order.status = "invalid"
		return
	}
	challenge.status = "valid"
	// Another challenge may have decided the authorization meanwhile.
	if order.authzStatus == "pending" {
		order.authzStatus = "valid"
		order.status = "ready"
	}
}

// handleFinalize issues the certificates of a ready order and of no other
// (RFC 8555 §7.4). A refused CSR leaves the order ready.
func (d *FakeACMEDirectory) handleFinalize(w http.ResponseWriter, order *fakeOrder, req *signedRequest) {
	d.mu.Lock()
	status := order.status
	if status == "ready" {
		order.status = "processing"
	}
	d.mu.Unlock()
	if status != "ready" {
		d.problem(w, orderNotReady(status))
		return
	}

	certs, problem := d.issue(order.identifiers, req.payload)
	d.mu.Lock()
	if problem != nil {
		order.status = "ready"
	} else {
		order.certs = certs
		order.status = "valid"
	}
	d.mu.Unlock()
	if problem != nil {
		d.problem(w, problem)
		return
	}

	d.setHeaders(w)
	w.Header().Set("Location", d.URL+"/order/1")
	d.encodeJSON(w, d.orderObject(order))
}

// issue returns the certificates (DER, leaf-first) for a finalize payload,
// {"csr": base64url(CSR)}, on an order for ids.
func (d *FakeACMEDirectory) issue(ids []FakeIdentifier, payload []byte) ([][]byte, *fakeProblem) {
	var finalize struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &finalize); err != nil {
		return nil, malformed("finalize payload: %w", err)
	}
	csr, err := base64.RawURLEncoding.DecodeString(finalize.CSR)
	if err != nil {
		return nil, malformed("finalize csr: %w", err)
	}
	if len(csr) == 0 {
		return nil, malformed("finalize payload has no csr")
	}
	if dnsNames := orderedDNSNames(ids); dnsNames != nil {
		if err := csrNamesMatch(csr, dnsNames); err != nil {
			return nil, &fakeProblem{http.StatusForbidden, "badCSR", err}
		}
	}

	d.mu.Lock()
	certs := d.certs
	certsFromCSR := d.certsFromCSR
	d.mu.Unlock()
	if certsFromCSR == nil {
		return certs, nil
	}
	if certs, err = certsFromCSR(csr); err != nil {
		return nil, &fakeProblem{http.StatusInternalServerError, "serverInternal", err}
	}
	return certs, nil
}

// SetDeviceConfiguration defines the configuration template of the device
// with mac (any spelling deviceconfig.ParseMAC accepts): the order's
// device-configuration resource answers that MAC 204 while the order is ready
// and the template once it is valid, the way go-xkms's
// OrderDeviceConfigurationHandler does, and any other MAC the
// noDeviceConfiguration problem. An order in another state is not ready.
func (d *FakeACMEDirectory) SetDeviceConfiguration(mac string, template []byte) error {
	hw, err := deviceconfig.ParseMAC(mac)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deviceConfigMAC = hw.String()
	d.deviceConfigTemplate = append([]byte(nil), template...)
	return nil
}

func (d *FakeACMEDirectory) handleDeviceConfiguration(w http.ResponseWriter, order *fakeOrder, req *signedRequest) {
	var payload struct {
		MAC string `json:"mac"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		d.problem(w, malformed("device configuration payload: %w", err))
		return
	}
	hw, err := deviceconfig.ParseMAC(payload.MAC)
	if err != nil {
		d.problem(w, malformed("device configuration MAC: %w", err))
		return
	}

	d.mu.Lock()
	status := order.status
	configured := d.deviceConfigMAC
	template := d.deviceConfigTemplate
	d.mu.Unlock()

	if status != "ready" && status != "valid" {
		d.problem(w, orderNotReady(status))
		return
	}
	if configured == "" || configured != hw.String() {
		w.Header().Set("Replay-Nonce", d.nextNonce())
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		d.encodeJSON(w, map[string]interface{}{
			"type":   deviceconfig.ProblemTypeNoConfiguration,
			"detail": "no device configuration: use endorse-01",
		})
		return
	}
	w.Header().Set("Replay-Nonce", d.nextNonce())
	if status != "valid" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(template); err != nil {
		log.Printf("testutil: FakeACMEDirectory failed to write the device configuration: %v", err)
	}
}

// problem writes p as an RFC 8555 §6.7 problem document.
func (d *FakeACMEDirectory) problem(w http.ResponseWriter, p *fakeProblem) {
	d.setHeaders(w)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.status)
	d.encodeJSON(w, p.document())
}

// orderedDNSNames returns the sorted values of ids when every one is a DNS
// identifier, and nil otherwise: only such an order binds the CSR's names.
func orderedDNSNames(ids []FakeIdentifier) []string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		if id.Type != "dns" {
			return nil
		}
		names = append(names, id.Value)
	}
	sort.Strings(names)
	return names
}

// csrNamesMatch checks that the PKCS #10 request csr asks for exactly the
// DNS names want (sorted), as a real server requires (RFC 8555 §7.4). Like
// common servers it counts a subject common name as one of the CSR's names.
// An IP address, email address or URI SAN is no DNS identifier: a CSR that
// carries one does not match.
func csrNamesMatch(csr []byte, want []string) error {
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return fmt.Errorf("parse CSR: %w", err)
	}
	if len(req.IPAddresses) > 0 || len(req.EmailAddresses) > 0 || len(req.URIs) > 0 {
		return fmt.Errorf("CSR names IP addresses %v, email addresses %v, URIs %v on an order for DNS names %v",
			req.IPAddresses, req.EmailAddresses, req.URIs, want)
	}
	set := map[string]bool{}
	for _, n := range req.DNSNames {
		set[n] = true
	}
	if req.Subject.CommonName != "" {
		set[req.Subject.CommonName] = true
	}
	got := make([]string, 0, len(set))
	for n := range set {
		got = append(got, n)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		return fmt.Errorf("CSR names %v, order names %v", got, want)
	}
	return nil
}

// handleRevokeCert reports success for any certificate, mirroring the rest of
// this fake: it proves out client code that drives
// golang.org/x/crypto/acme.Client.RevokeCert, not CA revocation business
// logic (belongs to pkg/acme/server's own tests). A request signed by a key
// instead of an account must be signed by the certificate's (RFC 8555 §7.6).
func (d *FakeACMEDirectory) handleRevokeCert(w http.ResponseWriter, req *signedRequest) {
	var payload struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(req.payload, &payload); err != nil {
		d.problem(w, malformed("revokeCert payload: %w", err))
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(payload.Certificate)
	if err != nil {
		d.problem(w, malformed("revokeCert certificate: %w", err))
		return
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		d.problem(w, malformed("revokeCert certificate: %w", err))
		return
	}
	if req.account == "" {
		public, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !public.Equal(req.key.Key) {
			d.problem(w, &fakeProblem{http.StatusForbidden, "unauthorized", errors.New("the request is not signed by the certificate's key")})
			return
		}
	}
	d.setHeaders(w)
	w.WriteHeader(http.StatusOK)
}

// handleCert serves the chain of a valid order; before that there is none.
func (d *FakeACMEDirectory) handleCert(w http.ResponseWriter, order *fakeOrder, _ *signedRequest) {
	d.mu.Lock()
	status := order.status
	certs := order.certs
	d.mu.Unlock()
	if status != "valid" {
		d.problem(w, notFound("the order is %s and has no certificate", status))
		return
	}
	d.setHeaders(w)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	for _, der := range certs {
		if err := pemEncodeCertificate(w, der); err != nil {
			log.Printf("testutil: FakeACMEDirectory failed to PEM-encode a certificate: %v", err)
			return
		}
	}
}

// pemEncodeCertificate writes a single PEM-encoded CERTIFICATE block for
// der to w, matching the application/pem-certificate-chain media type
// golang.org/x/crypto/acme.Client.CreateOrderCert parses.
func pemEncodeCertificate(w http.ResponseWriter, der []byte) error {
	_, err := fmt.Fprintf(w, "-----BEGIN CERTIFICATE-----\n%s-----END CERTIFICATE-----\n", base64Wrap(der))
	return err
}

// base64Wrap base64-encodes der and inserts a newline every 64 characters,
// the line length PEM (RFC 7468) requires.
func base64Wrap(der []byte) string {
	full := base64.StdEncoding.EncodeToString(der)
	var b strings.Builder
	for i := 0; i < len(full); i += 64 {
		end := i + 64
		if end > len(full) {
			end = len(full)
		}
		b.WriteString(full[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}
