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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

const (
	// storeRefreshMargin is how long before its expiry a bearer token is
	// replaced.
	storeRefreshMargin = 5 * time.Minute

	// storeTokenTimeout bounds one request to a token endpoint.
	storeTokenTimeout = 30 * time.Second

	// storeTokenMaxResponse bounds what is read of a token endpoint's answer.
	storeTokenMaxResponse = 1 << 20
)

// errStoredNotJSON replaces the decoder's error, which quotes its input.
var errStoredNotJSON = errors.New("not the JSON document expected")

// undecidedError is a token request that ended with neither a token nor a
// refusal of the account: the stored key may still be good.
type undecidedError struct{ error }

// Unwrap returns the failure.
func (e undecidedError) Unwrap() error { return e.error }

// undecided reports whether err is an undecidedError.
func undecided(err error) bool {
	var target undecidedError
	return errors.As(err, &target)
}

// CredentialReader reads a named credential of the credential store. The
// caller destroys the returned buffer. The server's credential service
// implements it.
type CredentialReader interface {
	RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error)
}

// storeSource reads the credential of one account from the credential store.
type storeSource struct {
	reader   CredentialReader
	provider Provider
	account  string
	name     string
	client   *http.Client
}

// NewStoreSource returns a Source for account that takes its credential from
// the one reader holds under name, a JSON document:
//
//   - AWS: access_key_id, secret_access_key and, for a temporary key,
//     session_token.
//   - GCP: the service-account key file as Google issues it.
//   - Azure: tenant_id, client_id and client_secret.
//   - Cloudflare: api_token.
//
// An AWS key and a Cloudflare token are returned as stored, and read again for
// every call. A GCP or Azure key is traded for a bearer token at the public
// cloud's token endpoint; the token is held until shortly before it expires,
// and the stored key is read again for the next one. So a rotated credential
// is taken up without a restart.
//
// A refresh that finds the stored key missing, malformed or refused by the
// provider returns that failure and drops the held token. So does one that
// cannot read the credential store, because nothing then shows that the key is
// still there. Only when the key was read and the token endpoint neither issues
// a token nor refuses the account (an outage, a rate limit, an unusable answer)
// is the held token served until it expires.
//
// A document of a wrong form is refused with an error that names the stored
// credential and none of its content. A nil reader, or a nil pointer as the
// reader, returns ErrNoSource.
func NewStoreSource(reader CredentialReader, provider Provider, account, name string) (Source, error) {
	return newStoreSource(reader, provider, account, name, http.DefaultTransport)
}

func newStoreSource(reader CredentialReader, provider Provider, account, name string, transport http.RoundTripper) (Source, error) {
	// A nil *credentials.Service is no nil interface, and panics when read.
	if v := reflect.ValueOf(reader); !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil()) {
		return nil, ErrNoSource
	}
	switch provider {
	case ProviderAWS, ProviderGCP, ProviderAzure, ProviderCloudflare:
	default:
		return nil, fmt.Errorf("cloudidentity: account %q: unknown provider %q", account, provider)
	}
	if strings.TrimSpace(account) == "" {
		return nil, fmt.Errorf("cloudidentity: stored credential %q names no account", name)
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("cloudidentity: account %q names no stored credential", account)
	}
	return newCachingSource(&storeSource{
		reader:   reader,
		provider: provider,
		account:  account,
		name:     name,
		client: &http.Client{
			Transport: transport,
			Timeout:   storeTokenTimeout,
			// A redirect would carry the key to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, storeRefreshMargin, undecided), nil
}

// Credential implements Source.
func (s *storeSource) Credential(ctx context.Context, scope string) (*Credential, error) {
	switch s.provider {
	case ProviderAWS:
		return s.awsKey(ctx)
	case ProviderGCP:
		return s.gcpToken(ctx, scope)
	case ProviderAzure:
		return s.azureToken(ctx, scope)
	case ProviderCloudflare:
		return s.cloudflareToken(ctx)
	default:
		return nil, ErrNoSource
	}
}

func (s *storeSource) awsKey(ctx context.Context) (*Credential, error) {
	var key struct {
		AccessKeyID     string            `json:"access_key_id"`
		SecretAccessKey types.SecretBytes `json:"secret_access_key"`
		SessionToken    types.SecretBytes `json:"session_token"`
	}
	err := s.read(ctx, &key)
	if err == nil && (key.AccessKeyID == "" || len(key.SecretAccessKey) == 0) {
		err = s.malformed("access_key_id and secret_access_key are required")
	}
	if err != nil {
		key.SecretAccessKey.Wipe()
		key.SessionToken.Wipe()
		return nil, err
	}
	return &Credential{
		Provider: s.provider,
		Account:  s.account,
		KeyID:    key.AccessKeyID,
		Secret:   key.SecretAccessKey,
		Token:    key.SessionToken,
	}, nil
}

func (s *storeSource) cloudflareToken(ctx context.Context) (*Credential, error) {
	var key struct {
		APIToken types.SecretBytes `json:"api_token"`
	}
	err := s.read(ctx, &key)
	if err == nil && len(key.APIToken) == 0 {
		err = s.malformed("api_token is required")
	}
	if err != nil {
		key.APIToken.Wipe()
		return nil, err
	}
	return &Credential{Provider: s.provider, Account: s.account, Token: key.APIToken}, nil
}

// read decodes the stored document into key. On an error key can hold part of
// it, so the caller wipes key's secrets on every path.
func (s *storeSource) read(ctx context.Context, key any) error {
	buf, err := s.reader.RetrieveCredentialBuffer(ctx, s.name)
	if err != nil {
		return fmt.Errorf("cloudidentity: read stored credential %q: %w", s.name, err)
	}
	if buf == nil {
		return fmt.Errorf("cloudidentity: read stored credential %q: %w", s.name, errNoCredential)
	}
	defer buf.Destroy()
	err = buf.WithBytes(func(document []byte) error {
		if json.Unmarshal(document, key) != nil {
			return errStoredNotJSON
		}
		return nil
	})
	if errors.Is(err, errStoredNotJSON) {
		return s.malformed(errStoredNotJSON.Error())
	}
	if err != nil {
		return fmt.Errorf("cloudidentity: read stored credential %q: %w", s.name, err)
	}
	return nil
}

// malformed reports a stored document of a wrong form. reason carries nothing
// of the document.
func (s *storeSource) malformed(reason string) error {
	return fmt.Errorf("cloudidentity: stored credential %q is not a valid %s credential: %s", s.name, s.provider, reason)
}

// requestToken posts form to a provider's OAuth 2.0 token endpoint and returns
// the bearer token it answers with.
func (s *storeSource) requestToken(ctx context.Context, endpoint string, form url.Values) (*Credential, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: token request for account %q: %w", s.account, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	asked := time.Now()
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, undecidedError{fmt.Errorf("cloudidentity: token request for account %q: %w", s.account, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, storeTokenMaxResponse))
	defer secure.Wipe(body)
	if err != nil {
		return nil, undecidedError{fmt.Errorf("cloudidentity: read the token for account %q: %w", s.account, err)}
	}

	if resp.StatusCode != http.StatusOK {
		return nil, s.tokenRefusal(resp.StatusCode, body)
	}
	var answer struct {
		AccessToken types.SecretBytes `json:"access_token"`
		TokenType   string            `json:"token_type"`
		ExpiresIn   int32             `json:"expires_in"` // seconds
	}
	// The decoder's error quotes the answer, so it is not passed on.
	if json.Unmarshal(body, &answer) != nil || len(answer.AccessToken) == 0 ||
		!strings.EqualFold(answer.TokenType, "Bearer") || answer.ExpiresIn <= 0 {
		answer.AccessToken.Wipe()
		return nil, undecidedError{fmt.Errorf("cloudidentity: %s answered account %q with no usable bearer token", s.provider, s.account)}
	}
	return &Credential{
		Provider: s.provider,
		Account:  s.account,
		Token:    answer.AccessToken,
		Expires:  asked.Add(time.Duration(answer.ExpiresIn) * time.Second),
	}, nil
}

// tokenRefusal turns a token endpoint's error answer into an error: a refusal
// of the account is an *AuthError; an outage, a rate limit or a redirect is an
// undecidedError. Of the body it passes on only an error code RFC 6749 defines.
func (s *storeSource) tokenRefusal(status int, body []byte) error {
	var answer struct {
		Error string `json:"error"`
	}
	cause := fmt.Errorf("token endpoint answered with status %d", status)
	if json.Unmarshal(body, &answer) == nil {
		switch answer.Error {
		case "invalid_request", "invalid_client", "invalid_grant", "invalid_scope",
			"unauthorized_client", "unsupported_grant_type":
			cause = fmt.Errorf("%w: %s", cause, answer.Error)
		}
	}
	if status >= 400 && status < 500 &&
		status != http.StatusRequestTimeout && status != http.StatusTooManyRequests {
		return &AuthError{Provider: s.provider, Account: s.account, Err: cause}
	}
	return undecidedError{fmt.Errorf("cloudidentity: %s gave account %q no token: %w", s.provider, s.account, cause)}
}

// requireScope refuses an empty scope, for which no provider issues a token.
func (s *storeSource) requireScope(scope string) error {
	if scope == "" {
		return fmt.Errorf("cloudidentity: a %s token for account %q needs a scope", s.provider, s.account)
	}
	return nil
}
