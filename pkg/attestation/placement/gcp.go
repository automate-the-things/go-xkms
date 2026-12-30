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

package placement

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// gcpIssuer is the issuer of a Compute Engine instance identity token.
	gcpIssuer = "https://accounts.google.com"
	// gcpAudiencePrefix precedes the nonce in the token's audience.
	gcpAudiencePrefix = "xkms-placement:"
	// gcpClockSkew is how far the issuer's clock may be ahead of this one: a
	// token is issued for the appraisal, moments before it is checked.
	gcpClockSkew = time.Minute
)

// gcpToken is the part of an instance identity token's payload the verifier
// reads.
type gcpToken struct {
	jwt.Claims
	Google struct {
		// ComputeEngine is present only in a token the metadata server
		// issued to an instance in the full format. A service account's
		// token has the same issuer and any audience, but not this member.
		ComputeEngine *struct {
			Zone string `json:"zone"`
		} `json:"compute_engine"`
	} `json:"google"`
}

// verifyGCP checks a Compute Engine instance identity token: a compact JWS
// signed RS256 with a key of Google's published set.
func verifyGCP(doc Document, nonce []byte, set keySet, now time.Time) (Claims, error) {
	if len(doc.Signature) != 0 {
		return Claims{}, fmt.Errorf("%w: a GCP token has no detached signature", ErrMalformed)
	}
	payload, err := verifyRS256(string(doc.Document), set)
	if err != nil {
		return Claims{}, fmt.Errorf("GCP token: %w", err)
	}
	token, err := readGCPToken(payload)
	if err != nil {
		return Claims{}, err
	}
	if token.Issuer != gcpIssuer {
		return Claims{}, fmt.Errorf("%w: GCP token issuer is %q", ErrForged, token.Issuer)
	}
	want := gcpAudiencePrefix + base64.RawURLEncoding.EncodeToString(nonce)
	if len(token.Audience) != 1 || token.Audience[0] != want {
		return Claims{}, fmt.Errorf("%w: GCP token audience", ErrNonceMismatch)
	}
	if err := checkGCPValidity(token.Claims, now); err != nil {
		return Claims{}, err
	}
	if token.Google.ComputeEngine == nil {
		return Claims{}, fmt.Errorf("%w: GCP token has no google.compute_engine member", ErrMalformed)
	}
	return Claims{InfrastructureProvider: ProviderGCP, Zone: token.Google.ComputeEngine.Zone}, nil
}

// readGCPToken reads the members of a token's payload the verifier relies on.
// Each is read by its exact name, so a member in another case neither states
// nor clears a claim. A registered claim that is stated as null is refused: it
// is not an omitted one.
func readGCPToken(payload []byte) (gcpToken, error) {
	// A map, because a struct field would also match a name in other case.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(payload, &members); err != nil {
		return gcpToken{}, fmt.Errorf("%w: GCP token payload: %w", ErrMalformed, err)
	}
	var token gcpToken
	for _, claim := range []struct {
		name string
		into any
	}{
		{"iss", &token.Issuer},
		{"aud", &token.Audience},
		{"exp", &token.Expiry},
		{"iat", &token.IssuedAt},
		{"nbf", &token.NotBefore},
	} {
		stated, ok := members[claim.name]
		if !ok {
			continue
		}
		if string(stated) == "null" {
			return gcpToken{}, fmt.Errorf("%w: GCP token states %s as null", ErrMalformed, claim.name)
		}
		if err := json.Unmarshal(stated, claim.into); err != nil {
			return gcpToken{}, fmt.Errorf("%w: GCP token claim %s: %w", ErrMalformed, claim.name, err)
		}
	}
	if stated, ok := members["google"]; ok {
		if err := json.Unmarshal(stated, &token.Google); err != nil {
			return gcpToken{}, fmt.Errorf("%w: GCP token claim google: %w", ErrMalformed, err)
		}
	}
	return token, nil
}

// verifyRS256 checks a compact JWS signed RS256 with the key of set its
// protected header names, and returns the payload.
func verifyRS256(token string, set keySet) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		var alg *jose.ErrUnexpectedSignatureAlgorithm
		if errors.As(err, &alg) {
			return nil, fmt.Errorf("%w: signature algorithm %q, want RS256", ErrForged, alg.Got)
		}
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: %d signatures, want 1", ErrMalformed, len(jws.Signatures))
	}
	id := jws.Signatures[0].Protected.KeyID
	key, ok := set.rsa[id]
	if !ok {
		return nil, fmt.Errorf("%w: key %q is not in the held set", ErrForged, id)
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForged, err)
	}
	return payload, nil
}

// checkGCPValidity checks the times the token states against now. A token has
// to state when it was issued and when it expires; the time before which it is
// not valid (nbf) is optional and is checked when the token states it.
func checkGCPValidity(c jwt.Claims, now time.Time) error {
	if c.Expiry == nil || c.IssuedAt == nil {
		return fmt.Errorf("%w: GCP token states no issue time or no expiry", ErrMalformed)
	}
	if expiry := c.Expiry.Time(); !now.Before(expiry) {
		return fmt.Errorf("%w: GCP token expired at %s", ErrExpired, expiry.UTC().Format(time.RFC3339))
	}
	if issued := c.IssuedAt.Time(); issued.After(now.Add(gcpClockSkew)) {
		return fmt.Errorf("%w: GCP token is issued at %s", ErrExpired, issued.UTC().Format(time.RFC3339))
	}
	if c.NotBefore != nil {
		if start := c.NotBefore.Time(); start.After(now.Add(gcpClockSkew)) {
			return fmt.Errorf("%w: GCP token is not valid before %s", ErrExpired, start.UTC().Format(time.RFC3339))
		}
	}
	return nil
}
