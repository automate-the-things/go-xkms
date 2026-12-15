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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
// It exists to test client code that must talk to something shaped like a
// real ACME server — including go-xkms's enroll-01 and device-attest-01
// device-identity challenges, whose CSR is a packed TCG-CSR-IDEVID rather
// than a standard PKCS#10 request. Testing an actual CA's issuance and
// TCG-CSR-IDEVID verification logic belongs to pkg/acme/server,
// pkg/acme/challenges and pkg/ca's own tests.
type FakeACMEDirectory struct {
	*httptest.Server

	mu             sync.Mutex
	nonceCounter   int64
	challengeTypes []string
	certs          [][]byte

	orderStatus     string
	authzStatus     string
	challengeStatus string

	// accountKeys tracks the JWK (RFC 7517, encoded as jwkEncode in
	// golang.org/x/crypto/acme produces it — deterministic per public key)
	// of every account key that has completed a newAccount request, so a
	// repeat request for the same key is answered per RFC 8555 §7.3.1
	// rather than treated as a brand new account.
	accountKeys map[string]bool

	// accountJWK is the JWK of the latest newAccount request: an http-01
	// validator receives the key authorization derived from it.
	accountJWK string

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

	// identifiers are the identifiers of the latest new-order request; the
	// order and its authorization name them, the http-01 validator gets the
	// first one's value, and finalize of an order of DNS identifiers refuses
	// a CSR whose DNS names differ (RFC 8555 §7.4). A request without any
	// leaves defaultIdentifiers.
	identifiers []FakeIdentifier

	// deviceConfigMAC and deviceConfigTemplate, set with
	// SetDeviceConfiguration, are the one device configuration the order's
	// device-configuration resource answers for; with none set (or another
	// MAC) it answers the noDeviceConfiguration problem.
	deviceConfigMAC      string
	deviceConfigTemplate []byte
}

// FakeIdentifier is an ACME identifier object (RFC 8555 §9.7.7).
type FakeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// defaultIdentifiers name the order until a new-order request names its own.
var defaultIdentifiers = []FakeIdentifier{{Type: "permanent-identifier", Value: "device-under-test"}}

// OrderedIdentifiers returns the identifiers of the latest new-order
// request, so a test can assert what the client ordered.
func (d *FakeACMEDirectory) OrderedIdentifiers() []FakeIdentifier {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]FakeIdentifier(nil), d.identifiers...)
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
		challengeTypes:  challengeTypes,
		certs:           certs,
		orderStatus:     "pending",
		authzStatus:     "pending",
		challengeStatus: "pending",
		identifiers:     defaultIdentifiers,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", d.handleDirectory)
	mux.HandleFunc("/new-nonce", d.handleNewNonce)
	mux.HandleFunc("/new-account", d.handleNewAccount)
	mux.HandleFunc("/new-order", d.handleNewOrder)
	mux.HandleFunc("/order/1", d.handleOrder)
	mux.HandleFunc("/order/1/device-configuration", d.handleDeviceConfiguration)
	mux.HandleFunc("/authz/1", d.handleAuthz)
	mux.HandleFunc("/challenge/", d.handleChallenge)
	mux.HandleFunc("/finalize/1", d.handleFinalize)
	mux.HandleFunc("/cert/1", d.handleCert)
	mux.HandleFunc("/revoke-cert", d.handleRevokeCert)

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
	n := atomic.AddInt64(&d.nonceCounter, 1)
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("fake-nonce-%d-%d", n, time.Now().UnixNano())))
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
//   - A POST-as-GET existing-account lookup (Client.GetReg, payload
//     {"onlyReturnExisting":true}): 200 OK with the existing account if the
//     key is known, otherwise 404 with an accountDoesNotExist problem
//     document, per §7.3.1.
func (d *FakeACMEDirectory) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	jwk, onlyReturnExisting, err := parseACMEAccountJWS(r)
	if err != nil {
		d.setHeaders(w)
		w.WriteHeader(http.StatusBadRequest)
		d.encodeJSON(w, map[string]interface{}{
			"type":   "urn:ietf:params:acme:error:malformed",
			"detail": err.Error(),
		})
		return
	}

	d.mu.Lock()
	known := d.accountKeys[jwk]
	if onlyReturnExisting && !known {
		d.mu.Unlock()
		d.setHeaders(w)
		w.WriteHeader(http.StatusNotFound)
		d.encodeJSON(w, map[string]interface{}{
			"type":   "urn:ietf:params:acme:error:accountDoesNotExist",
			"detail": "no account associated with this key",
		})
		return
	}
	if !known {
		if d.accountKeys == nil {
			d.accountKeys = make(map[string]bool)
		}
		d.accountKeys[jwk] = true
	}
	d.accountJWK = jwk
	d.mu.Unlock()

	d.setHeaders(w)
	w.Header().Set("Location", d.URL+"/account/1")
	if known {
		w.WriteHeader(http.StatusOK)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
	d.encodeJSON(w, map[string]interface{}{
		"status":  "valid",
		"contact": []string{"mailto:test@example.com"},
		"orders":  d.URL + "/account/1/orders",
	})
}

// parseACMEAccountJWS extracts the account public key (as its raw JWK JSON,
// a stable identity for a given key since golang.org/x/crypto/acme encodes
// it deterministically with a fixed field order) and the
// "onlyReturnExisting" flag from a JWS-wrapped newAccount request body, per
// RFC 7515 §3.2 and RFC 8555 §7.3.
func parseACMEAccountJWS(r *http.Request) (jwk string, onlyReturnExisting bool, err error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return "", false, err
	}

	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return "", false, err
	}

	protectedJSON, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		return "", false, err
	}
	var protected struct {
		JWK json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(protectedJSON, &protected); err != nil {
		return "", false, err
	}
	if len(protected.JWK) == 0 {
		return "", false, errors.New("newAccount request missing jwk in protected header")
	}

	if jws.Payload != "" {
		payloadJSON, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			return "", false, err
		}
		var payload struct {
			OnlyReturnExisting bool `json:"onlyReturnExisting"`
		}
		if err := json.Unmarshal(payloadJSON, &payload); err != nil {
			return "", false, err
		}
		onlyReturnExisting = payload.OnlyReturnExisting
	}

	return string(protected.JWK), onlyReturnExisting, nil
}

// jwkThumbprint is the RFC 7638 SHA-256 thumbprint of jwk, base64url without
// padding: the hash of the key's required members in lexicographic order.
func jwkThumbprint(jwk string) (string, error) {
	var k map[string]string
	if err := json.Unmarshal([]byte(jwk), &k); err != nil {
		return "", fmt.Errorf("account jwk: %w", err)
	}
	var members []string
	switch k["kty"] {
	case "EC":
		members = []string{"crv", "kty", "x", "y"}
	case "RSA":
		members = []string{"e", "kty", "n"}
	case "OKP":
		members = []string{"crv", "kty", "x"}
	default:
		return "", fmt.Errorf("account jwk: unsupported kty %q", k["kty"])
	}
	parts := make([]string, 0, len(members))
	for _, m := range members {
		v, err := json.Marshal(k[m])
		if err != nil {
			return "", err
		}
		parts = append(parts, fmt.Sprintf("%q:%s", m, v))
	}
	sum := sha256.Sum256([]byte("{" + strings.Join(parts, ",") + "}"))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// parseACMEFinalizeCSR extracts the raw CSR bytes from a JWS-wrapped
// finalize request body, per RFC 8555 §7.4 (the payload is {"csr":
// base64url(csrDER)} -- golang.org/x/crypto/acme.Client.CreateOrderCert's
// exact request shape).
func parseACMEFinalizeCSR(r *http.Request) ([]byte, error) {
	payloadJSON, err := parseACMEJWSPayload(r)
	if err != nil {
		return nil, err
	}
	var payload struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return nil, err
	}

	return base64.RawURLEncoding.DecodeString(payload.CSR)
}

// parseACMEJWSPayload returns the decoded payload of a flattened JWS request
// body (RFC 7515 §7.2.2); a POST-as-GET's empty payload decodes to nothing.
func parseACMEJWSPayload(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}

	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, err
	}

	return base64.RawURLEncoding.DecodeString(jws.Payload)
}

func (d *FakeACMEDirectory) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	ids := defaultIdentifiers
	if payload, err := parseACMEJWSPayload(r); err == nil && len(payload) > 0 {
		var req struct {
			Identifiers []FakeIdentifier `json:"identifiers"`
		}
		if err := json.Unmarshal(payload, &req); err == nil && len(req.Identifiers) > 0 {
			ids = req.Identifiers
		}
	}

	d.setHeaders(w)

	d.mu.Lock()
	d.orderStatus = "pending"
	d.authzStatus = "pending"
	d.challengeStatus = "pending"
	d.identifiers = ids
	d.mu.Unlock()

	w.Header().Set("Location", d.URL+"/order/1")
	w.WriteHeader(http.StatusCreated)
	d.encodeJSON(w, map[string]interface{}{
		"status":         "pending",
		"expires":        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"identifiers":    ids,
		"authorizations": []string{d.URL + "/authz/1"},
		"finalize":       d.URL + "/finalize/1",
	})
}

func (d *FakeACMEDirectory) handleOrder(w http.ResponseWriter, r *http.Request) {
	d.setHeaders(w)

	d.mu.Lock()
	status := d.orderStatus
	ids := d.identifiers
	d.mu.Unlock()

	resp := map[string]interface{}{
		"status":         status,
		"expires":        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"identifiers":    ids,
		"authorizations": []string{d.URL + "/authz/1"},
		"finalize":       d.URL + "/finalize/1",
	}
	if status == "valid" {
		resp["certificate"] = d.URL + "/cert/1"
	}
	d.encodeJSON(w, resp)
}

func (d *FakeACMEDirectory) handleAuthz(w http.ResponseWriter, r *http.Request) {
	d.setHeaders(w)

	d.mu.Lock()
	status := d.authzStatus
	id := d.identifiers[0]
	d.mu.Unlock()

	challenges := make([]map[string]interface{}, 0, len(d.challengeTypes))
	for i, ct := range d.challengeTypes {
		challenges = append(challenges, map[string]interface{}{
			"type":   ct,
			"url":    fmt.Sprintf("%s/challenge/%d", d.URL, i+1),
			"token":  fmt.Sprintf("fake-token-%d", i+1),
			"status": status,
		})
	}

	d.encodeJSON(w, map[string]interface{}{
		"status":     status,
		"identifier": id,
		"challenges": challenges,
		"expires":    time.Now().Add(24 * time.Hour).Format(time.RFC3339),
	})
}

func (d *FakeACMEDirectory) handleChallenge(w http.ResponseWriter, r *http.Request) {
	d.setHeaders(w)

	idx := strings.TrimPrefix(r.URL.Path, "/challenge/")
	token := "fake-token-" + idx
	var challengeType string
	d.mu.Lock()
	for i, ct := range d.challengeTypes {
		if fmt.Sprintf("%d", i+1) == idx {
			challengeType = ct
			break
		}
	}
	validate := d.http01Validate
	accountJWK := d.accountJWK
	identifier := d.identifiers[0].Value
	d.mu.Unlock()

	if r.Method == http.MethodPost {
		// The validator runs outside the lock: it calls back into the
		// client, which may poll this directory while it answers.
		result := "valid"
		if challengeType == "http-01" && validate != nil {
			thumb, err := jwkThumbprint(accountJWK)
			if err != nil || validate(identifier, token, token+"."+thumb) != nil {
				result = "invalid"
			}
		}
		d.mu.Lock()
		d.challengeStatus = result
		d.authzStatus = result
		if result == "valid" {
			d.orderStatus = "ready"
		} else {
			d.orderStatus = "invalid"
		}
		d.mu.Unlock()
	}
	d.mu.Lock()
	status := d.challengeStatus
	d.mu.Unlock()

	d.encodeJSON(w, map[string]interface{}{
		"type":   challengeType,
		"url":    d.URL + "/challenge/" + idx,
		"token":  token,
		"status": status,
	})
}

func (d *FakeACMEDirectory) handleFinalize(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	certsFromCSR := d.certsFromCSR
	ids := d.identifiers
	d.mu.Unlock()

	dnsNames := orderedDNSNames(ids)
	if certsFromCSR != nil || dnsNames != nil {
		csr, err := parseACMEFinalizeCSR(r)
		if err != nil {
			d.problem(w, http.StatusBadRequest, "malformed", err)
			return
		}
		if dnsNames != nil {
			if err := csrNamesMatch(csr, dnsNames); err != nil {
				d.problem(w, http.StatusForbidden, "badCSR", err)
				return
			}
		}
		if certsFromCSR != nil {
			certs, err := certsFromCSR(csr)
			if err != nil {
				d.problem(w, http.StatusInternalServerError, "serverInternal", err)
				return
			}
			d.mu.Lock()
			d.certs = certs
			d.mu.Unlock()
		}
	}

	d.setHeaders(w)

	d.mu.Lock()
	d.orderStatus = "valid"
	d.mu.Unlock()

	w.Header().Set("Location", d.URL+"/order/1")
	d.encodeJSON(w, map[string]interface{}{
		"status":         "valid",
		"expires":        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"identifiers":    ids,
		"authorizations": []string{d.URL + "/authz/1"},
		"finalize":       d.URL + "/finalize/1",
		"certificate":    d.URL + "/cert/1",
	})
}

// SetDeviceConfiguration defines the configuration template of the device
// with mac (any spelling deviceconfig.ParseMAC accepts): the order's
// device-configuration resource answers that MAC 204 while the order is not
// yet valid and the template once it is, the way go-xkms's
// OrderDeviceConfigurationHandler does, and any other MAC the
// noDeviceConfiguration problem.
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

func (d *FakeACMEDirectory) handleDeviceConfiguration(w http.ResponseWriter, r *http.Request) {
	payload, err := parseACMEJWSPayload(r)
	if err != nil {
		d.problem(w, http.StatusBadRequest, "malformed", err)
		return
	}
	var req struct {
		MAC string `json:"mac"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		d.problem(w, http.StatusBadRequest, "malformed", err)
		return
	}
	hw, err := deviceconfig.ParseMAC(req.MAC)
	if err != nil {
		d.problem(w, http.StatusBadRequest, "malformed", err)
		return
	}

	d.mu.Lock()
	status := d.orderStatus
	configured := d.deviceConfigMAC
	template := d.deviceConfigTemplate
	d.mu.Unlock()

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

// problem writes an RFC 8555 §6.7 problem document of the given error type.
func (d *FakeACMEDirectory) problem(w http.ResponseWriter, status int, errType string, err error) {
	d.setHeaders(w)
	w.WriteHeader(status)
	d.encodeJSON(w, map[string]interface{}{
		"type":   "urn:ietf:params:acme:error:" + errType,
		"detail": err.Error(),
	})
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

// handleRevokeCert accepts any well-formed revocation request and reports
// success, mirroring the rest of this fake: it proves out client code that
// drives golang.org/x/crypto/acme.Client.RevokeCert, not CA revocation
// business logic (belongs to pkg/acme/server's own tests).
func (d *FakeACMEDirectory) handleRevokeCert(w http.ResponseWriter, _ *http.Request) {
	d.setHeaders(w)
	w.WriteHeader(http.StatusOK)
}

func (d *FakeACMEDirectory) handleCert(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	for _, der := range d.certs {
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
