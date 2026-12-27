package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"golang.org/x/crypto/acme"
)

// maxFinalizeResponse bounds the finalize response body the client reads.
const maxFinalizeResponse = 1 << 20

// errNoReplayNonce is returned when the server answers a nonce request
// without a Replay-Nonce header.
var errNoReplayNonce = errors.New("acme server sent no Replay-Nonce")

// endorseFinalizePayload is the endorse-01 finalize payload: the CSR and the
// endorsement request the device showed, which the server binds to the
// admin's approval.
type endorseFinalizePayload struct {
	CSR                string `json:"csr"`
	EndorsementRequest string `json:"endorsementRequest"`
}

// staticNonce hands go-jose the one nonce a request carries.
type staticNonce string

func (n staticNonce) Nonce() (string, error) { return string(n), nil }

// finalizeEndorsement finalizes an endorse-01 order with a payload carrying
// the endorsement request beside the CSR, waits for the order and returns
// the issued chain and its URL. acme.Client.CreateOrderCert sends only the
// CSR, so the finalize is a JWS post of the client's own, signed with the
// account key under the account's key ID.
func (c *Client) finalizeEndorsement(ctx context.Context, order *acme.Order, csrDER []byte, request string) ([][]byte, string, error) {
	payload, err := json.Marshal(endorseFinalizePayload{
		CSR:                base64.RawURLEncoding.EncodeToString(csrDER),
		EndorsementRequest: request,
	})
	if err != nil {
		return nil, "", err
	}
	kid, err := c.accountKID(ctx)
	if err != nil {
		return nil, "", err
	}
	dir, err := c.client.Discover(ctx)
	if err != nil {
		return nil, "", err
	}
	nonce, err := c.fetchNonce(ctx, dir.NonceURL)
	if err != nil {
		return nil, "", err
	}

	// One retry on badNonce, with the nonce the refusal carried (RFC 8555
	// §6.5).
	for attempt := 0; ; attempt++ {
		var next string
		next, err = c.postFinalize(ctx, order.FinalizeURL, kid, nonce, payload)
		if err == nil {
			break
		}
		var acmeErr *acme.Error
		if attempt > 0 || next == "" || !errors.As(err, &acmeErr) ||
			acmeErr.ProblemType != "urn:ietf:params:acme:error:badNonce" {
			return nil, "", err
		}
		nonce = next
	}

	done, err := c.client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, "", err
	}
	if done.CertURL == "" {
		return nil, "", fmt.Errorf("order %s is %s with no certificate URL", order.URI, done.Status)
	}
	chain, err := c.client.FetchCert(ctx, done.CertURL, true)
	if err != nil {
		return nil, "", err
	}
	return chain, done.CertURL, nil
}

// accountKID returns the account URL the client signs requests under.
func (c *Client) accountKID(ctx context.Context) (string, error) {
	if c.client.KID != "" {
		return string(c.client.KID), nil
	}
	acct, err := c.client.GetReg(ctx, "")
	if err != nil {
		return "", err
	}
	return acct.URI, nil
}

// acmeHTTPClient is the HTTP client the ACME requests go through.
func (c *Client) acmeHTTPClient() *http.Client {
	if c.client.HTTPClient != nil {
		return c.client.HTTPClient
	}
	if c.httpClient != nil {
		return c.httpClient
	}
	return http.DefaultClient
}

// fetchNonce takes a fresh nonce from the server's newNonce resource.
func (c *Client) fetchNonce(ctx context.Context, nonceURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, nonceURL, nil)
	if err != nil {
		return "", err
	}
	res, err := c.acmeHTTPClient().Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	nonce := res.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", errNoReplayNonce
	}
	return nonce, nil
}

// postFinalize sends one signed finalize post. On refusal it returns the
// server's problem as an *acme.Error and the Replay-Nonce the refusal
// carried.
func (c *Client) postFinalize(ctx context.Context, url, kid, nonce string, payload []byte) (string, error) {
	// Read once: a rollover may replace the account key while this runs.
	accountSigner := c.AccountSigner()
	opaque := cryptosigner.Opaque(accountSigner)
	algs := opaque.Algs()
	if len(algs) == 0 {
		return "", fmt.Errorf("account key %T has no JWS algorithm", accountSigner.Public())
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algs[0], Key: opaque}, &jose.SignerOptions{
		NonceSource: staticNonce(nonce),
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": url,
			"kid": kid,
		},
	})
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(jws.FullSerialize()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	res, err := c.acmeHTTPClient().Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxFinalizeResponse))
	if err != nil {
		return "", err
	}
	if res.StatusCode == http.StatusOK {
		return "", nil
	}
	problem := &acme.Error{StatusCode: res.StatusCode, Header: res.Header}
	var doc struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(body, &doc) == nil {
		problem.ProblemType = doc.Type
		problem.Detail = doc.Detail
	}
	return res.Header.Get("Replay-Nonce"), problem
}
