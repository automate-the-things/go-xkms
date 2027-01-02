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
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// rolesAnywhereSessionSeconds is the session asked of IAM Roles Anywhere. The
// profile and the role can shorten it.
const rolesAnywhereSessionSeconds = 3600

// awsSessionRequest is the body of CreateSession.
type awsSessionRequest struct {
	DurationSeconds int    `json:"durationSeconds"`
	ProfileARN      string `json:"profileArn"`
	RoleARN         string `json:"roleArn"`
	TrustAnchorARN  string `json:"trustAnchorArn"`
}

// awsSessionAnswer is the part of the CreateSession answer that is used.
type awsSessionAnswer struct {
	CredentialSet []struct {
		Credentials struct {
			AccessKeyID     string     `json:"accessKeyId"`
			SecretAccessKey secretText `json:"secretAccessKey"`
			SessionToken    secretText `json:"sessionToken"`
			Expiration      time.Time  `json:"expiration"`
		} `json:"credentials"`
	} `json:"credentialSet"`
}

// awsExchange calls CreateSession of IAM Roles Anywhere. AWS has no scope.
func awsExchange(cfg FederationConfig, endpoint *url.URL) exchangeFunc {
	target := endpoint.JoinPath("sessions").String()
	return func(ctx context.Context, client *http.Client, cert *tls.Certificate, _ string) (*Credential, error) {
		body, err := json.Marshal(awsSessionRequest{
			DurationSeconds: rolesAnywhereSessionSeconds,
			ProfileARN:      cfg.ProfileARN,
			RoleARN:         cfg.RoleARN,
			TrustAnchorARN:  cfg.TrustAnchorARN,
		})
		if err != nil {
			return nil, fmt.Errorf("encode the session request: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("build the session request: %w", err)
		}
		if err := signAWS(req, body, cert, cfg.Region, time.Now()); err != nil {
			return nil, err
		}

		var answer awsSessionAnswer
		if err := post(client, req, &answer); err != nil {
			return nil, err
		}
		if len(answer.CredentialSet) != 1 {
			return nil, errResponse
		}
		got := answer.CredentialSet[0].Credentials
		cred := &Credential{
			KeyID:   got.AccessKeyID,
			Secret:  []byte(got.SecretAccessKey),
			Token:   []byte(got.SessionToken),
			Expires: got.Expiration,
		}
		if cred.KeyID == "" || len(cred.Secret) == 0 || len(cred.Token) == 0 || cred.Expires.IsZero() {
			cred.Zero()
			return nil, errResponse
		}
		return cred, nil
	}
}

// signAWS adds the headers of the certificate and the signature by its key.
func signAWS(req *http.Request, body []byte, cert *tls.Certificate, region string, now time.Time) error {
	var algorithm string
	switch cert.Leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		algorithm = "AWS4-X509-RSA-SHA256"
	case *ecdsa.PublicKey:
		algorithm = "AWS4-X509-ECDSA-SHA256"
	default:
		return fmt.Errorf("%w: AWS takes an RSA or ECDSA key here, not %s", errIdentity, cert.Leaf.PublicKeyAlgorithm)
	}

	date := now.UTC().Format("20060102T150405Z")
	chain := make([]string, len(cert.Certificate))
	for i, der := range cert.Certificate {
		chain[i] = base64.StdEncoding.EncodeToString(der)
	}

	// Sorted by name, as the canonical request wants them.
	headers := [][2]string{
		{"content-type", "application/json"},
		{"host", req.URL.Host},
		{"x-amz-date", date},
		{"x-amz-x509", chain[0]},
	}
	if len(chain) > 1 {
		headers = append(headers, [2]string{"x-amz-x509-chain", strings.Join(chain[1:], ",")})
	}
	var canonical strings.Builder
	names := make([]string, len(headers))
	for i, h := range headers {
		names[i] = h[0]
		canonical.WriteString(h[0] + ":" + h[1] + "\n")
		if h[0] != "host" {
			req.Header.Set(h[0], h[1])
		}
	}
	signed := strings.Join(names, ";")

	// The request has no query.
	request := strings.Join([]string{
		req.Method, req.URL.EscapedPath(), "", canonical.String(), signed, hexSHA256(body),
	}, "\n")
	scope := date[:8] + "/" + region + "/rolesanywhere/aws4_request"
	digest := sha256.Sum256([]byte(strings.Join([]string{algorithm, date, scope, hexSHA256([]byte(request))}, "\n")))

	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("%w: its key cannot sign", errIdentity)
	}
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return fmt.Errorf("sign the session request: %w", err)
	}
	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		algorithm, cert.Leaf.SerialNumber, scope, signed, hex.EncodeToString(signature)))
	return nil
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
