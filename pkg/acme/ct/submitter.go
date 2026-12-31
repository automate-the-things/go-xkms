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

package ct

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// maxResponseSize bounds an add-pre-chain response. The largest one RFC
	// 6962 §4.2 allows carries 64 KiB of extensions and 64 KiB of signature,
	// both in base64.
	maxResponseSize = 256 << 10

	// maxErrorText bounds the text of a log's error response kept in the
	// error.
	maxErrorText = 512
)

// HTTPLogSubmitter implements LogSubmitter using HTTP.
type HTTPLogSubmitter struct {
	client *http.Client
}

// NewHTTPLogSubmitter creates a new HTTP-based CT log submitter.
func NewHTTPLogSubmitter(client *http.Client) *HTTPLogSubmitter {
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
		}
	}
	return &HTTPLogSubmitter{client: client}
}

// addPrecertChainRequest is the request format for add-pre-chain endpoint.
type addPrecertChainRequest struct {
	Chain []string `json:"chain"`
}

// addPrecertChainResponse is the response format from add-pre-chain endpoint.
type addPrecertChainResponse struct {
	SCTVersion Version `json:"sct_version"`
	ID         string  `json:"id"`
	Timestamp  uint64  `json:"timestamp"`
	Extensions string  `json:"extensions"`
	Signature  string  `json:"signature"`
}

// SubmitPrecert submits a precertificate to a CT log and returns the verified
// SCT. A log that LogGroup validation refuses, or whose MaxChainLength the
// precertificate and chain exceed, is sent nothing. A context that has already
// ended is reported before either. An answer with a status other than 200 is
// reported by that status, whatever its size.
func (s *HTTPLogSubmitter) SubmitPrecert(ctx context.Context, precertDER []byte, chain [][]byte, log LogGroup) (*SignedCertificateTimestamp, error) {
	if err := ctx.Err(); err != nil {
		return nil, transportError(ctx, "before sending", err)
	}

	// Refuse a log that cannot be reached, or whose SCTs could not be
	// verified, before submitting to it.
	if err := log.validate(); err != nil {
		return nil, err
	}
	if err := log.checkChainLength(chain); err != nil {
		return nil, err
	}

	// Build the chain (precert + issuing chain)
	fullChain := make([]string, 0, len(chain)+1)
	fullChain = append(fullChain, base64.StdEncoding.EncodeToString(precertDER))
	for _, cert := range chain {
		fullChain = append(fullChain, base64.StdEncoding.EncodeToString(cert))
	}

	// Create request
	reqBody := addPrecertChainRequest{Chain: fullChain}
	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return nil, caerrors.SerializationFailureError("ct: log submission failed: marshaling request: %v", err)
	}

	// Build URL
	url := strings.TrimSuffix(log.URL, "/") + "/ct/v1/add-pre-chain"

	// Create HTTP request
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, caerrors.ConnectionFailureError("ct: log submission failed: creating request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	// Send request
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, transportError(ctx, "sending request", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			slog.Debug("ct: failed to close response body", slog.String("error", closeErr.Error()))
		}
	}()

	// Read response
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return nil, transportError(ctx, "reading response", err)
	}

	// Check the status before the size: it says why the log refused, and
	// only the start of the body is kept.
	if resp.StatusCode != http.StatusOK {
		return nil, caerrors.ConnectionFailureError("ct: log submission failed: HTTP %d: %s",
			resp.StatusCode, body[:min(len(body), maxErrorText)])
	}
	if len(body) > maxResponseSize {
		return nil, &errs.Detail{
			Err:    ErrCTSubmissionFailed,
			Detail: fmt.Sprintf("response larger than %d bytes", maxResponseSize),
		}
	}

	// Parse response
	var sctResp addPrecertChainResponse
	if err := json.Unmarshal(body, &sctResp); err != nil {
		return nil, caerrors.SerializationFailureError("ct: log submission failed: parsing response: %v", err)
	}

	sct, err := s.responseToSCT(&sctResp, log)
	if err != nil {
		return nil, err
	}

	// RFC 6962 §3.2: verify the SCT's signature over the precert_entry
	// before relying on it.
	if err := VerifySCT(sct, log, precertDER, chain); err != nil {
		return nil, err
	}
	return sct, nil
}

// transportError reports a request that failed while doing action. It is
// ErrCTSubmissionTimeout when a deadline ended it, and otherwise keeps err, so
// a cancelled submission matches context.Canceled.
func transportError(ctx context.Context, action string, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return &errs.Joined{Lead: ErrCTSubmissionTimeout, Detail: action, Cause: context.DeadlineExceeded}
	}
	return &caerrors.TrustedCAError{
		Type:   caerrors.ConnectionFailure,
		Detail: fmt.Sprintf("ct: log submission failed: %s: %v", action, err),
		Cause:  err,
	}
}

// responseToSCT converts the API response to an SCT.
func (s *HTTPLogSubmitter) responseToSCT(resp *addPrecertChainResponse, log LogGroup) (*SignedCertificateTimestamp, error) {
	sct := &SignedCertificateTimestamp{
		Version:   resp.SCTVersion,
		Timestamp: resp.Timestamp,
	}

	// Decode log ID
	idBytes, err := base64.StdEncoding.DecodeString(resp.ID)
	if err != nil {
		return nil, caerrors.SerializationFailureError("SCT decoding failed: decoding log ID: %v", err)
	}
	if len(idBytes) != 32 {
		return nil, caerrors.MalformedError("SCT decoding failed: invalid log ID length: %d", len(idBytes))
	}
	copy(sct.LogID[:], idBytes)

	// Decode extensions
	if resp.Extensions != "" {
		sct.Extensions, err = base64.StdEncoding.DecodeString(resp.Extensions)
		if err != nil {
			return nil, caerrors.SerializationFailureError("SCT decoding failed: decoding extensions: %v", err)
		}
	}

	// Decode signature
	sigBytes, err := base64.StdEncoding.DecodeString(resp.Signature)
	if err != nil {
		return nil, caerrors.SerializationFailureError("SCT decoding failed: decoding signature: %v", err)
	}

	// Parse signature structure
	if len(sigBytes) < 4 {
		return nil, caerrors.MalformedError("SCT decoding failed: signature too short")
	}

	sct.Signature.HashAlgorithm = HashAlgorithm(sigBytes[0])
	sct.Signature.SigAlgorithm = SignatureAlgorithm(sigBytes[1])

	sigLen := int(sigBytes[2])<<8 | int(sigBytes[3])
	if len(sigBytes) < 4+sigLen {
		return nil, caerrors.MalformedError("SCT decoding failed: signature data incomplete")
	}
	if len(sigBytes) > 4+sigLen {
		return nil, invalidSCTError("SCT decoding failed: %d bytes after the signature", len(sigBytes)-4-sigLen)
	}
	sct.Signature.Signature = sigBytes[4:]

	return sct, nil
}
