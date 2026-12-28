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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
)

// errTypeAlreadyReplaced is the problem type of a newOrder whose "replaces"
// names a certificate another order already replaces (RFC 9773 §7.4).
const errTypeAlreadyReplaced = acmeErrorURNPrefix + common.ErrTypeAlreadyReplaced

// signedRequest POSTs payload to url, signed by the account key under the
// account URL, for the requests golang.org/x/crypto/acme has no call for. A
// nil payload is a POST-as-GET (RFC 8555 §6.3). A nonce the server refuses is
// replaced and the request sent once more. Any answer but status want is an
// error, which wraps the server's problem as an *ACMEError.
func (c *Client) signedRequest(ctx context.Context, url string, payload any, want int) (*signedResponse, error) {
	// Empty and not nil: go-jose leaves a nil payload out of the JWS, and
	// a POST-as-GET must carry the member as "".
	body := []byte{}
	if payload != nil {
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return nil, fmt.Errorf("acme-client: request for %s: %w", url, err)
		}
	}
	resp, err := c.postJWS(ctx, url, body)
	if err != nil {
		return nil, err
	}
	if resp.status == want {
		return resp, nil
	}
	if resp.status < http.StatusBadRequest {
		return nil, fmt.Errorf("acme-client: POST %s: unexpected status %d, want %d", url, resp.status, want)
	}
	problem, err := ParseACMEErrorFromBytes(resp.body, resp.status)
	if err != nil {
		return nil, fmt.Errorf("acme-client: POST %s: status %d: %w", url, resp.status, err)
	}
	return nil, fmt.Errorf("acme-client: POST %s: status %d: %w", url, resp.status, problem)
}

// orderRequest is the newOrder payload with the RFC 9773 §5 "replaces".
type orderRequest struct {
	Identifiers []Identifier `json:"identifiers"`
	Replaces    string       `json:"replaces"`
}

// orderResponse is the order object a newOrder answers (RFC 8555 §7.1.3).
type orderResponse struct {
	Status         string       `json:"status"`
	Expires        time.Time    `json:"expires"`
	Identifiers    []Identifier `json:"identifiers"`
	NotBefore      time.Time    `json:"notBefore"`
	NotAfter       time.Time    `json:"notAfter"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate"`
}

// openOrder opens an order for ids. replaces is the RFC 9773 identifier of
// the certificate the order replaces, empty for none. It is sent only to a
// server whose directory lists renewalInfo; any other server gets an
// ordinary order (RFC 9773 §5).
func (c *Client) openOrder(ctx context.Context, ids []acme.AuthzID, replaces string) (*acme.Order, error) {
	if replaces == "" {
		return c.authorizeOrder(ctx, ids)
	}
	supported, err := c.SupportsARI(ctx)
	if err != nil {
		return nil, fmt.Errorf("acme-client: check for renewalInfo: %w", err)
	}
	if !supported {
		c.logger.Info("server lists no renewalInfo; ordering without replaces")
		return c.authorizeOrder(ctx, ids)
	}
	return c.postReplacingOrder(ctx, ids, replaces)
}

// postReplacingOrder sends the newOrder that names the certificate it
// replaces. The error wraps ErrAlreadyReplaced when another order already
// replaces that certificate.
func (c *Client) postReplacingOrder(ctx context.Context, ids []acme.AuthzID, replaces string) (*acme.Order, error) {
	dir, err := c.client.Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("acme-client: directory: %w", err)
	}
	request := orderRequest{Identifiers: make([]Identifier, len(ids)), Replaces: replaces}
	for i, id := range ids {
		request.Identifiers[i] = Identifier{Type: id.Type, Value: id.Value}
	}
	resp, err := c.signedRequest(ctx, dir.OrderURL, request, http.StatusCreated)
	if err != nil {
		var problem *ACMEError
		if errors.As(err, &problem) && problem.Type == errTypeAlreadyReplaced {
			return nil, fmt.Errorf("%w: %w", ErrAlreadyReplaced, err)
		}
		return nil, err
	}
	if resp.location == "" {
		return nil, errors.New("acme-client: newOrder answer has no Location")
	}
	var answer orderResponse
	if err := json.Unmarshal(resp.body, &answer); err != nil {
		return nil, fmt.Errorf("acme-client: newOrder answer: %w", err)
	}
	order := &acme.Order{
		URI:         resp.location,
		Status:      answer.Status,
		Expires:     answer.Expires,
		NotBefore:   answer.NotBefore,
		NotAfter:    answer.NotAfter,
		AuthzURLs:   answer.Authorizations,
		FinalizeURL: answer.Finalize,
		CertURL:     answer.Certificate,
	}
	for _, id := range answer.Identifiers {
		order.Identifiers = append(order.Identifiers, acme.AuthzID{Type: id.Type, Value: id.Value})
	}
	return order, nil
}
