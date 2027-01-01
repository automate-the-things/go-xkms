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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

const (
	// metadataURL is the link-local address of the metadata service, the same
	// at all three providers. The address and not a host name, so that no
	// resolver decides who answers.
	metadataURL = "http://169.254.169.254"

	awsSessionPath = "/latest/api/token"
	awsRolePath    = "/latest/meta-data/iam/security-credentials/"
	gcpTokenPath   = "/computeMetadata/v1/instance/service-accounts/default/token"
	azureTokenPath = "/metadata/identity/oauth2/token"

	// azureTokenVersion is the version of the token interface.
	azureTokenVersion = "2018-02-01"

	// azureDefaultScope ends an Azure scope that asks for all a resource
	// grants; the metadata service takes the resource without it.
	azureDefaultScope = "/.default"

	// awsSessionSeconds is the lifetime of the session token, which serves
	// the two requests that follow it.
	awsSessionSeconds = "60"

	// metadataTimeout bounds one request to the metadata service.
	metadataTimeout = 10 * time.Second

	// metadataMaxResponse is the longest answer that is read.
	metadataMaxResponse = 64 << 10
)

// instanceSource reads the identity of the machine from the provider's
// metadata service.
type instanceSource struct {
	provider Provider
	account  string
	client   *http.Client
}

// NewInstanceSource returns a Source for account that takes the identity the
// provider gives the machine this process runs on, from that provider's
// metadata service:
//
//   - AWS: the key of the role of the instance profile. Only the form with a
//     session token (IMDSv2) is used.
//   - GCP: an access token of the default service account. It carries the
//     access scopes the machine was given, whatever scope is asked for.
//   - Azure: an access token of the managed identity. The scope is a resource
//     followed by "/.default". A machine with more than one user-assigned
//     identity and no system-assigned one is refused by Azure.
//
// Nothing else is tried: no environment variable, no file and no proxy
// setting is read, so a machine without an identity gets an error. A
// credential is held until shortly before it expires.
func NewInstanceSource(provider Provider, account string) (Source, error) {
	return newInstanceSource(provider, account, metadataTransport())
}

// metadataTransport carries requests to the metadata service. Proxy stays nil:
// the default transport takes one from the environment, and it would see the
// credential.
func metadataTransport() *http.Transport {
	return &http.Transport{
		DialContext:       (&net.Dialer{Timeout: metadataTimeout}).DialContext,
		DisableKeepAlives: true,
	}
}

func newInstanceSource(provider Provider, account string, transport http.RoundTripper) (Source, error) {
	switch provider {
	case ProviderAWS, ProviderGCP, ProviderAzure:
	default:
		return nil, fmt.Errorf("cloudidentity: account %q: provider %q gives a machine no identity", account, provider)
	}
	if strings.TrimSpace(account) == "" {
		return nil, fmt.Errorf("cloudidentity: the %s identity of the machine names no account", provider)
	}
	return NewCachingSource(&instanceSource{
		provider: provider,
		account:  account,
		client: &http.Client{
			Transport: transport,
			Timeout:   metadataTimeout,
			// A redirect would carry the session token to another address.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, storeRefreshMargin), nil
}

// Credential implements Source.
func (s *instanceSource) Credential(ctx context.Context, scope string) (*Credential, error) {
	switch s.provider {
	case ProviderAWS:
		return s.awsRoleKey(ctx)
	case ProviderGCP:
		return s.gcpToken(ctx)
	case ProviderAzure:
		return s.azureToken(ctx, scope)
	default:
		return nil, ErrNoSource
	}
}

// awsRoleKey asks for a session token, then for the name of the machine's
// role, then for that role's key.
func (s *instanceSource) awsRoleKey(ctx context.Context) (*Credential, error) {
	session, err := s.ask(ctx, http.MethodPut, awsSessionPath,
		http.Header{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": {awsSessionSeconds}})
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(session)
	if len(session) == 0 {
		return nil, s.unusable("session token")
	}
	header := http.Header{"X-Aws-Ec2-Metadata-Token": {string(session)}}

	listed, err := s.ask(ctx, http.MethodGet, awsRolePath, header)
	if err != nil {
		return nil, err
	}
	// An instance profile holds one role.
	role := strings.TrimSpace(string(listed))
	if role == "" || strings.ContainsAny(role, "/\r\n") {
		return nil, s.unusable("role name")
	}

	body, err := s.ask(ctx, http.MethodGet, awsRolePath+url.PathEscape(role), header)
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(body)
	var key struct {
		Code            string
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey types.SecretBytes
		Token           types.SecretBytes
		Expiration      time.Time
	}
	// The decoder's error quotes the answer, so it is not passed on.
	if json.Unmarshal(body, &key) != nil || (key.Code != "" && key.Code != "Success") ||
		key.AccessKeyID == "" || len(key.SecretAccessKey) == 0 || len(key.Token) == 0 ||
		!key.Expiration.After(time.Now()) {
		key.SecretAccessKey.Wipe()
		key.Token.Wipe()
		return nil, s.unusable("role key")
	}
	return &Credential{
		Provider: s.provider,
		Account:  s.account,
		KeyID:    key.AccessKeyID,
		Secret:   key.SecretAccessKey,
		Token:    key.Token,
		Expires:  key.Expiration,
	}, nil
}

func (s *instanceSource) gcpToken(ctx context.Context) (*Credential, error) {
	asked := time.Now()
	return s.bearer(ctx, gcpTokenPath, http.Header{"Metadata-Flavor": {"Google"}}, func(answer *instanceToken) time.Time {
		return asked.Add(time.Duration(seconds(answer.ExpiresIn)) * time.Second)
	})
}

func (s *instanceSource) azureToken(ctx context.Context, scope string) (*Credential, error) {
	resource, ok := strings.CutSuffix(scope, azureDefaultScope)
	if !ok || resource == "" {
		return nil, fmt.Errorf("cloudidentity: an azure token for account %q needs a scope that ends in %s", s.account, azureDefaultScope)
	}
	query := url.Values{"api-version": {azureTokenVersion}, "resource": {resource}}
	return s.bearer(ctx, azureTokenPath+"?"+query.Encode(), http.Header{"Metadata": {"true"}}, func(answer *instanceToken) time.Time {
		// expires_in counts from the issue of the token, which the service
		// may have held for hours; expires_on is the time itself.
		return time.Unix(seconds(answer.ExpiresOn), 0)
	})
}

// instanceToken is the answer of a token interface. Google writes its numbers
// as numbers, Azure as strings.
type instanceToken struct {
	AccessToken types.SecretBytes `json:"access_token"`
	TokenType   string            `json:"token_type"`
	ExpiresIn   json.Number       `json:"expires_in"`
	ExpiresOn   json.Number       `json:"expires_on"`
}

// seconds returns the whole seconds n states, or 0 when it states none that
// can be a lifetime or a time.
func seconds(n json.Number) int64 {
	v, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil || v < 0 || v > 1<<32 {
		return 0
	}
	return v
}

func (s *instanceSource) bearer(ctx context.Context, path string, header http.Header, expiry func(*instanceToken) time.Time) (*Credential, error) {
	body, err := s.ask(ctx, http.MethodGet, path, header)
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(body)
	var answer instanceToken
	// The decoder's error quotes the answer, so it is not passed on.
	if json.Unmarshal(body, &answer) != nil || len(answer.AccessToken) == 0 ||
		!strings.EqualFold(answer.TokenType, "Bearer") || !expiry(&answer).After(time.Now()) {
		answer.AccessToken.Wipe()
		return nil, s.unusable("bearer token")
	}
	return &Credential{
		Provider: s.provider,
		Account:  s.account,
		Token:    answer.AccessToken,
		Expires:  expiry(&answer),
	}, nil
}

// ask sends one request to the metadata service and returns the answer, which
// the caller wipes.
func (s *instanceSource) ask(ctx context.Context, method, path string, header http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, metadataURL+path, nil)
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: metadata request for account %q: %w", s.account, err)
	}
	req.Header = header.Clone()
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudidentity: metadata request for account %q: %w", s.account, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, s.refusal(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, metadataMaxResponse+1))
	if err != nil {
		secure.Wipe(body)
		return nil, fmt.Errorf("cloudidentity: read the metadata answer for account %q: %w", s.account, err)
	}
	if len(body) > metadataMaxResponse {
		secure.Wipe(body)
		return nil, fmt.Errorf("cloudidentity: the %s metadata answer for account %q is longer than %d bytes", s.provider, s.account, metadataMaxResponse)
	}
	return body, nil
}

// refusal turns an error status into an error: a refusal of the machine is an
// *AuthError; an outage, a rate limit or a redirect is not. The body is not
// passed on.
func (s *instanceSource) refusal(status int) error {
	cause := fmt.Errorf("metadata service answered with status %d", status)
	transient := status < 400 || status >= 500 ||
		status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
	if s.provider == ProviderAzure {
		// Azure asks callers to try again after these two as well.
		transient = transient || status == http.StatusNotFound || status == http.StatusGone
	}
	if transient {
		return fmt.Errorf("cloudidentity: %s gave account %q no machine identity: %w", s.provider, s.account, cause)
	}
	return &AuthError{Provider: s.provider, Account: s.account, Err: cause}
}

// unusable reports an answer without what was asked for. It carries nothing
// of the answer.
func (s *instanceSource) unusable(what string) error {
	return fmt.Errorf("cloudidentity: the %s metadata service answered account %q with no usable %s", s.provider, s.account, what)
}
