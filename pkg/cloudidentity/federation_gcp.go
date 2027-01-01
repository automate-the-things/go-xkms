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

package cloudidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// gcpTokenRequest is the body of the token exchange.
type gcpTokenRequest struct {
	GrantType          string `json:"grant_type"`
	Audience           string `json:"audience"`
	Scope              string `json:"scope"`
	RequestedTokenType string `json:"requested_token_type"`
	SubjectToken       string `json:"subject_token"`
	SubjectTokenType   string `json:"subject_token_type"`
}

// gcpExchange exchanges the certificate, which client presents in the TLS
// handshake, at the Security Token Service.
func gcpExchange(cfg FederationConfig, endpoint *url.URL) exchangeFunc {
	target := endpoint.JoinPath("v1", "token").String()
	audience := "//iam.googleapis.com/" + strings.TrimPrefix(cfg.WorkloadProvider, "//iam.googleapis.com/")
	return func(ctx context.Context, client *http.Client, cert *tls.Certificate, scope string) (*Credential, error) {
		if !gcpKey(cert.Leaf.PublicKey) {
			return nil, fmt.Errorf("%w: GCP takes an RSA key of 2048 to 4096 bits, or an ECDSA key on P-256 or P-384", errIdentity)
		}
		// encoding/json writes a []byte as standard base64, which is what
		// the list holds.
		chain, err := json.Marshal(cert.Certificate)
		if err != nil {
			return nil, fmt.Errorf("encode the certificate chain: %w", err)
		}
		body, err := json.Marshal(gcpTokenRequest{
			GrantType:          "urn:ietf:params:oauth:grant-type:token-exchange",
			Audience:           audience,
			Scope:              scope,
			RequestedTokenType: "urn:ietf:params:oauth:token-type:access_token",
			SubjectToken:       string(chain),
			SubjectTokenType:   "urn:ietf:params:oauth:token-type:mtls",
		})
		if err != nil {
			return nil, fmt.Errorf("encode the token request: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("build the token request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")

		asked := time.Now()
		var answer bearerAnswer
		if err := post(client, req, &answer); err != nil {
			return nil, err
		}
		return answer.credential(asked)
	}
}

// gcpKey reports whether GCP takes a certificate of this key.
func gcpKey(pub any) bool {
	switch pub := pub.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen() >= 2048 && pub.N.BitLen() <= 4096
	case *ecdsa.PublicKey:
		return pub.Curve == elliptic.P256() || pub.Curve == elliptic.P384()
	default:
		return false
	}
}
