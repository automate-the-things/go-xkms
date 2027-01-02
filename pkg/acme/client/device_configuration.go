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

package client

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
)

// maxDeviceConfigurationSize bounds a downloaded device configuration, a
// transport limit of the client: the store sets no bound on a template.
const maxDeviceConfigurationSize = 4 << 20

// deviceConfigurationContentType is the media type the server sends a
// downloaded configuration as.
const deviceConfigurationContentType = "application/octet-stream"

// signedResponse is the server's answer to one signed POST.
type signedResponse struct {
	status      int
	contentType string
	body        []byte
	// nonce is the Replay-Nonce the server answered with.
	nonce string
	// location is the URL of the resource the request created.
	location string
}

// DeviceConfiguration downloads the configuration the server holds for the
// device of a finalized enroll-01 order. orderURL is the order's URL and mac
// the device's MAC address. A server that holds no configuration for the
// device answers the no-configuration problem and the error wraps
// ErrNoDeviceConfiguration; any other refusal is returned as is.
func (c *Client) DeviceConfiguration(ctx context.Context, orderURL string, mac net.HardwareAddr) ([]byte, error) {
	resp, err := c.postDeviceConfiguration(ctx, orderURL, mac)
	if err != nil {
		return nil, err
	}
	if resp.status != http.StatusOK {
		return nil, fmt.Errorf("acme-client: device configuration: the server answered %d with no template", resp.status)
	}
	// The server sends a template as application/octet-stream: any other
	// 200, a proxy's login or fallback page, is not a configuration.
	mediaType, _, err := mime.ParseMediaType(resp.contentType)
	if err != nil || mediaType != deviceConfigurationContentType {
		return nil, fmt.Errorf("acme-client: device configuration: the server answered 200 with content type %q, want %s",
			resp.contentType, deviceConfigurationContentType)
	}
	return resp.body, nil
}

// DeviceConfigurationDefined asks the server, for an order enroll-01 has
// validated but not yet finalized, whether the device's tenant defined a
// configuration for it. It returns nil when one exists (the device finalizes
// enroll-01), an error wrapping ErrNoDeviceConfiguration when none does (the
// device goes to endorse-01, and nothing has been issued), and any other
// answer as an error. The server releases no template before finalize.
func (c *Client) DeviceConfigurationDefined(ctx context.Context, orderURL string, mac net.HardwareAddr) error {
	resp, err := c.postDeviceConfiguration(ctx, orderURL, mac)
	if err != nil {
		return err
	}
	// Only the server's 204 says a configuration exists: a 200, such as a
	// proxy's login or fallback page, is not that answer.
	if resp.status != http.StatusNoContent {
		return fmt.Errorf("acme-client: device configuration: unexpected status %d, want %d", resp.status, http.StatusNoContent)
	}
	return nil
}

// postDeviceConfiguration POSTs mac to the order's device-configuration
// resource and returns a 2xx answer. Only the
// no-configuration problem type (deviceconfig.ProblemTypeNoConfiguration)
// wraps ErrNoDeviceConfiguration: any other refusal, a 404 from a server
// or proxy without the route included, is returned as an error.
func (c *Client) postDeviceConfiguration(ctx context.Context, orderURL string, mac net.HardwareAddr) (*signedResponse, error) {
	if len(mac) == 0 {
		return nil, fmt.Errorf("acme-client: device configuration: empty MAC address")
	}
	payload, err := json.Marshal(map[string]string{"mac": mac.String()})
	if err != nil {
		return nil, err
	}
	url := strings.TrimSuffix(orderURL, "/") + "/device-configuration"

	resp, err := c.postJWS(ctx, url, payload)
	if err != nil {
		return nil, err
	}
	if resp.status >= 200 && resp.status < 300 {
		return resp, nil
	}
	problem, _ := ParseACMEErrorFromBytes(resp.body, resp.status)
	if resp.status == http.StatusNotFound && problem.Type == deviceconfig.ProblemTypeNoConfiguration {
		return nil, fmt.Errorf("%w: %w", ErrNoDeviceConfiguration, problem)
	}
	return nil, fmt.Errorf("acme-client: device configuration: %w", problem)
}

// postJWS POSTs payload to url as a JWS signed by the account key with the
// account URL as kid (RFC 8555 §6.2). A badNonce answer is retried once with
// the nonce it carried. It returns the final answer, its body read up to
// maxDeviceConfigurationSize.
func (c *Client) postJWS(ctx context.Context, url string, payload []byte) (*signedResponse, error) {
	kid, err := c.registeredAccountKID(ctx)
	if err != nil {
		return nil, err
	}
	nonce, err := c.directoryNonce(ctx)
	if err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		resp, err := c.postSigned(ctx, url, kid, nonce, payload)
		if err != nil {
			return nil, err
		}
		if attempt > 0 || resp.status < 400 {
			return resp, nil
		}
		problem, _ := ParseACMEErrorFromBytes(resp.body, resp.status)
		if problem.Type != ErrTypeBadNonce {
			return resp, nil
		}
		next := resp.nonce
		if next == "" {
			if next, err = c.directoryNonce(ctx); err != nil {
				return nil, err
			}
		}
		nonce = next
	}
}

// postSigned sends one signed request and returns the server's answer.
func (c *Client) postSigned(ctx context.Context, url, kid, nonce string, payload []byte) (*signedResponse, error) {
	jws, err := c.signJWS(url, kid, nonce, payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(jws))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("acme-client: POST %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDeviceConfigurationSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResponseReadFailed, err)
	}
	if len(body) > maxDeviceConfigurationSize {
		return nil, fmt.Errorf("acme-client: response from %s exceeds %d bytes", url, maxDeviceConfigurationSize)
	}
	return &signedResponse{
		status:      resp.StatusCode,
		contentType: resp.Header.Get("Content-Type"),
		body:        body,
		nonce:       resp.Header.Get("Replay-Nonce"),
		location:    resp.Header.Get("Location"),
	}, nil
}

// registeredAccountKID returns the account URL, registering the account first when
// the client has not yet done so.
func (c *Client) registeredAccountKID(ctx context.Context) (string, error) {
	if err := c.ensureAccountRegistered(ctx); err != nil {
		return "", err
	}
	c.mutex.RLock()
	kid := c.accountURL
	c.mutex.RUnlock()
	if kid != "" {
		return kid, nil
	}
	account, err := c.client.GetReg(ctx, "")
	if err != nil {
		return "", fmt.Errorf("acme-client: account URL: %w", err)
	}
	if account.URI == "" {
		return "", ErrInvalidAccountURI
	}
	c.mutex.Lock()
	c.accountURL = account.URI
	c.mutex.Unlock()
	return account.URI, nil
}

// directoryNonce asks the directory's newNonce resource for a fresh nonce.
func (c *Client) directoryNonce(ctx context.Context) (string, error) {
	dir, err := c.client.Discover(ctx)
	if err != nil {
		return "", fmt.Errorf("acme-client: directory: %w", err)
	}
	if dir.NonceURL == "" {
		return "", errors.New("acme-client: directory has no newNonce resource")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, dir.NonceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("acme-client: new nonce: %w", err)
	}
	_ = resp.Body.Close()
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", errors.New("acme-client: new nonce: no Replay-Nonce header")
	}
	return nonce, nil
}

// signJWS signs payload with the account key in the flattened JWS JSON
// serialization RFC 8555 §6.2 requires.
//
// The account key is read under the client's mutex, the lock
// AccountKeyRollover swaps it under, so a request signs with one consistent
// key: the old one or the new one, never a torn read.
func (c *Client) signJWS(url, kid, nonce string, payload []byte) (string, error) {
	c.mutex.RLock()
	accountSigner := c.accountSigner
	c.mutex.RUnlock()
	signer := &accountOpaqueSigner{signer: accountSigner}
	alg, err := signer.alg()
	if err != nil {
		return "", err
	}
	joseSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: signer}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"kid":   kid,
			"url":   url,
			"nonce": nonce,
		},
	})
	if err != nil {
		return "", fmt.Errorf("acme-client: JWS signer: %w", err)
	}
	object, err := joseSigner.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("acme-client: JWS sign: %w", err)
	}
	serialized := object.FullSerialize()
	if len(payload) == 0 {
		// POST-as-GET (RFC 8555 section 6.3) carries "payload": "", which
		// go-jose's serializer omits; the server needs the member present.
		return withEmptyPayload(serialized)
	}
	return serialized, nil
}

// withEmptyPayload adds the empty "payload" member to a flattened JWS.
func withEmptyPayload(serialized string) (string, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(serialized), &envelope); err != nil {
		return "", fmt.Errorf("acme-client: JWS envelope: %w", err)
	}
	envelope["payload"] = json.RawMessage(`""`)
	out, err := json.Marshal(envelope)
	if err != nil {
		return "", fmt.Errorf("acme-client: JWS envelope: %w", err)
	}
	return string(out), nil
}

// accountOpaqueSigner adapts the account crypto.Signer, which may live in a
// hardware module, to go-jose.
type accountOpaqueSigner struct {
	signer crypto.Signer
}

// alg returns the JWS algorithm for the account key's type.
func (s *accountOpaqueSigner) alg() (jose.SignatureAlgorithm, error) {
	if s.signer == nil {
		return "", errors.New("acme-client: no account key")
	}
	switch pub := s.signer.Public().(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return jose.ES256, nil
		case elliptic.P384():
			return jose.ES384, nil
		case elliptic.P521():
			return jose.ES512, nil
		}
		return "", fmt.Errorf("acme-client: unsupported account key curve %s", pub.Curve.Params().Name)
	case *rsa.PublicKey:
		return jose.RS256, nil
	}
	return "", fmt.Errorf("acme-client: unsupported account key type %T", s.signer.Public())
}

func (s *accountOpaqueSigner) Public() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: s.signer.Public()}
}

func (s *accountOpaqueSigner) Algs() []jose.SignatureAlgorithm {
	alg, err := s.alg()
	if err != nil {
		return nil
	}
	return []jose.SignatureAlgorithm{alg}
}

func (s *accountOpaqueSigner) SignPayload(payload []byte, alg jose.SignatureAlgorithm) ([]byte, error) {
	var hash crypto.Hash
	switch alg {
	case jose.ES256, jose.RS256:
		hash = crypto.SHA256
	case jose.ES384:
		hash = crypto.SHA384
	case jose.ES512:
		hash = crypto.SHA512
	default:
		return nil, fmt.Errorf("acme-client: unsupported JWS algorithm %s", alg)
	}
	h := hash.New()
	h.Write(payload)
	sig, err := s.signer.Sign(rand.Reader, h.Sum(nil), hash)
	if err != nil {
		return nil, err
	}
	pub, ok := s.signer.Public().(*ecdsa.PublicKey)
	if !ok {
		return sig, nil
	}
	// crypto.Signer returns ASN.1 DER for ECDSA; JWS wants r||s.
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &rs); err != nil {
		return nil, fmt.Errorf("acme-client: ECDSA signature: %w", err)
	}
	size := (pub.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	rs.R.FillBytes(out[:size])
	rs.S.FillBytes(out[size:])
	return out, nil
}

var _ jose.OpaqueSigner = (*accountOpaqueSigner)(nil)
