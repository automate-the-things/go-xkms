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

package certificate

import (
	"context"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

const (
	serviceName = "certificate"
)

// Client provides ACME certificate operations as defined in RFC 8555.
type Client interface {
	// Get retrieves a certificate from the ACME server.
	// RFC 8555 Section 7.4.2.
	Get(ctx context.Context, req *GetRequest) (*GetResponse, error)

	// Revoke revokes a certificate.
	// RFC 8555 Section 7.6.
	Revoke(ctx context.Context, req *RevokeRequest) (*RevokeResponse, error)
}

// acmeClient implements the Client interface.
type acmeClient struct {
	transport transport.Transport
}

// NewClient creates a new certificate client with the given transport.
func NewClient(t transport.Transport) Client {
	return &acmeClient{transport: t}
}

// errNoCertificate reports a reply that holds no certificate.
func errNoCertificate() error {
	return errors.NewInternal("certificate.Get", "no certificate in transport response")
}

// embeddedChain returns the chain of the embedded transport's typed response,
// which holds it as a string. A plain map and an HTTP envelope are not that
// response: a "certificate" member there is the server's own metadata.
func embeddedChain(raw interface{}) (string, bool) {
	if _, ok := raw.(map[string]interface{}); ok || client.ExtractStatusCode(raw) != 0 {
		return "", false
	}

	var reply struct {
		Certificate *string `json:"certificate"`
	}
	if err := client.MapResponse(raw, &reply); err != nil || reply.Certificate == nil {
		return "", false
	}
	return *reply.Certificate, true
}

// Get retrieves a certificate from the ACME server.
func (c *acmeClient) Get(ctx context.Context, req *GetRequest) (*GetResponse, error) {
	raw, err := c.transport.Request(ctx, serviceName, "get", req)
	if err != nil {
		return nil, err
	}

	// The QUIC transport answers with the typed response itself.
	if typed, ok := raw.(*GetResponse); ok {
		if typed == nil || typed.Chain == "" {
			return nil, errNoCertificate()
		}
		return typed, nil
	}

	resp := &GetResponse{
		Nonce:          client.ExtractNonce(raw),
		AlternateLinks: client.ExtractLinks(raw),
	}

	// PEM responses contain the certificate chain as raw body
	if client.IsPEMResponse(raw) {
		resp.Chain = string(client.ExtractBody(raw))
		if resp.Chain == "" {
			return nil, errNoCertificate()
		}
		return resp, nil
	}

	if chain, ok := embeddedChain(raw); ok {
		if chain == "" {
			return nil, errNoCertificate()
		}
		resp.Chain = chain
		return resp, nil
	}

	// JSON responses contain certificate metadata
	cert := &Certificate{}
	if err := client.MapResponse(raw, cert); err != nil {
		return nil, errors.Wrap(err, errors.CodeInternal, "certificate.Get",
			"failed to decode certificate response")
	}
	resp.Certificate = cert

	return resp, nil
}

// Revoke revokes a certificate.
func (c *acmeClient) Revoke(ctx context.Context, req *RevokeRequest) (*RevokeResponse, error) {
	raw, err := c.transport.Request(ctx, serviceName, "revoke", req)
	if err != nil {
		return nil, err
	}

	return &RevokeResponse{
		Nonce: client.ExtractNonce(raw),
	}, nil
}
