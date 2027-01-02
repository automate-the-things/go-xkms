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
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// azureAssertionLifetime is how long a client assertion may be used.
const azureAssertionLifetime = 5 * time.Minute

// azureExchange asks for a token by the client credentials grant, with a
// client assertion signed by the certificate's key.
func azureExchange(cfg FederationConfig, endpoint *url.URL) exchangeFunc {
	target := endpoint.JoinPath(url.PathEscape(cfg.DirectoryID), "oauth2", "v2.0", "token").String()
	return func(ctx context.Context, client *http.Client, cert *tls.Certificate, scope string) (*Credential, error) {
		asked := time.Now()
		assertion, err := azureAssertion(cert, cfg.ClientID, target, asked)
		if err != nil {
			return nil, err
		}
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {cfg.ClientID},
			"scope":                 {scope},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, fmt.Errorf("build the token request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		var answer bearerAnswer
		if err := post(client, req, &answer); err != nil {
			return nil, err
		}
		return answer.credential(asked)
	}
}

// azureAssertion returns the JWT that authenticates the application clientID
// to the token endpoint audience.
func azureAssertion(cert *tls.Certificate, clientID, audience string, now time.Time) (string, error) {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if _, isRSA := cert.Leaf.PublicKey.(*rsa.PublicKey); !ok || !isRSA {
		return "", fmt.Errorf("%w: Azure takes an RSA key, not %s", errIdentity, cert.Leaf.PublicKeyAlgorithm)
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("identifier of the client assertion: %w", err)
	}

	thumbprint := sha256.Sum256(cert.Leaf.Raw)
	header, err := json.Marshal(map[string]string{
		"alg":      "PS256",
		"typ":      "JWT",
		"x5t#S256": base64.RawURLEncoding.EncodeToString(thumbprint[:]),
	})
	if err != nil {
		return "", fmt.Errorf("encode the client assertion: %w", err)
	}
	claims, err := json.Marshal(map[string]any{
		"aud": audience,
		"iss": clientID,
		"sub": clientID,
		"jti": id.String(),
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(azureAssertionLifetime).Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("encode the client assertion: %w", err)
	}

	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signed))
	signature, err := signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		return "", fmt.Errorf("sign the client assertion: %w", err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
