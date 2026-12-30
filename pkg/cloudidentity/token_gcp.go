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
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

const (
	// gcpTokenURL is Google's OAuth 2.0 token endpoint. The key file's own
	// token_uri is not used: a stored document does not choose where an
	// assertion is sent.
	gcpTokenURL = "https://oauth2.googleapis.com/token"

	// gcpUniverse is the one Google Cloud universe gcpTokenURL serves.
	gcpUniverse = "googleapis.com"

	// gcpAssertionLifetime is the longest Google accepts.
	gcpAssertionLifetime = time.Hour

	// gcpClockSkew back-dates an assertion for a clock that runs ahead.
	gcpClockSkew = 10 * time.Second
)

// gcpToken trades the stored service-account key for an access token with the
// JWT bearer grant (RFC 7523).
func (s *storeSource) gcpToken(ctx context.Context, scope string) (*Credential, error) {
	if err := s.requireScope(scope); err != nil {
		return nil, err
	}
	var key struct {
		Type           string            `json:"type"`
		ClientEmail    string            `json:"client_email"`
		PrivateKeyID   string            `json:"private_key_id"`
		PrivateKey     types.SecretBytes `json:"private_key"`
		UniverseDomain string            `json:"universe_domain"`
	}
	defer key.PrivateKey.Wipe()
	if err := s.read(ctx, &key); err != nil {
		return nil, err
	}
	if key.Type != "service_account" {
		return nil, s.malformed("type is not service_account")
	}
	if key.ClientEmail == "" || key.PrivateKeyID == "" {
		return nil, s.malformed("client_email and private_key_id are required")
	}
	if key.UniverseDomain != "" && key.UniverseDomain != gcpUniverse {
		return nil, s.malformed("universe_domain is not " + gcpUniverse)
	}
	signer := parseGCPKey(key.PrivateKey)
	if signer == nil {
		return nil, s.malformed("private_key is not a PEM-encoded PKCS#8 RSA key")
	}

	issued := time.Now().Add(-gcpClockSkew)
	// Google accepts no other algorithm for a service-account key.
	assertion := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   key.ClientEmail,
		"scope": scope,
		"aud":   gcpTokenURL,
		"iat":   issued.Unix(),
		"exp":   issued.Add(gcpAssertionLifetime).Unix(),
	})
	assertion.Header["kid"] = key.PrivateKeyID
	signed, err := assertion.SignedString(signer)
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: sign with stored credential %q: %w", s.name, err)
	}
	return s.requestToken(ctx, gcpTokenURL, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {signed},
	})
}

// parseGCPKey returns the RSA key of a service-account key file, or nil when
// encoded holds none.
func parseGCPKey(encoded []byte) *rsa.PrivateKey {
	block, _ := pem.Decode(encoded)
	if block == nil {
		return nil
	}
	defer secure.Wipe(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil
	}
	key, _ := parsed.(*rsa.PrivateKey)
	return key
}
