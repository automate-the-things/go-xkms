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

package quic

import (
	"bytes"
	"context"
	"encoding/json"
	goerrors "errors"
	"io"
	"net/http"
	"testing"

	acmeadmin "github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// roundTripFunc serves a request in-process in place of HTTP/3.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// xkmsdOrderNotFound is the problem body xkmsd's admin handler writes for an
// order lookup that misses (pkg/acme/admin writeProblem).
func xkmsdOrderNotFound(t *testing.T) []byte {
	t.Helper()
	body, err := json.Marshal(acmeadmin.ProblemDetail{
		Type:   "urn:trusted-ca:error:not-found",
		Title:  http.StatusText(http.StatusNotFound),
		Detail: "Order not found",
		Status: http.StatusNotFound,
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// A missing order over QUIC is a not-found error, so the admin SDK returns
// OrderNotFoundError (the desktop GUI answers 404, not 500): xkmsd's
// problem type is not an RFC 8555 URN, and the transport falls back to the
// HTTP status for it (#3137).
func TestAdminOrderGet_XKMSDNotFoundProblem(t *testing.T) {
	tr, err := NewTransport(&transport.Config{Address: "localhost:9444", TLSConfig: testTLSConfig()})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	defer tr.Close()
	qt := tr.(*Transport)

	body := xkmsdOrderNotFound(t)
	var gotURL string
	qt.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotURL = r.URL.String()
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Header:     http.Header{"Content-Type": []string{"application/problem+json"}},
			Body:       io.NopCloser(bytes.NewReader(body)),
			Request:    r,
		}, nil
	})

	if err := qt.parseACMEError("test", http.StatusNotFound, body); !errors.IsNotFound(err) {
		t.Fatalf("parseACMEError code = %v, want CodeNotFound", errors.Code(err))
	}

	_, err = admin.GetOrderForAccount(context.Background(), admin.NewClient(qt).Order(), 7, 42)
	var notFound *admin.OrderNotFoundError
	if !goerrors.As(err, &notFound) {
		t.Fatalf("GetOrderForAccount error = %T %v, want *admin.OrderNotFoundError", err, err)
	}
	if want := "https://localhost:9444/admin/orders/7?account_id=42"; gotURL != want {
		t.Fatalf("request URL = %q, want %q", gotURL, want)
	}
}

// A problem type the SDK does not know keeps the HTTP status's meaning for
// every status xkmsd's admin plane answers with.
func TestParseACMEError_UnknownTypeFallsBackToStatus(t *testing.T) {
	tr, err := NewTransport(&transport.Config{Address: "localhost:9444", TLSConfig: testTLSConfig()})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	defer tr.Close()
	qt := tr.(*Transport)

	for status, want := range map[int]errors.ErrorCode{
		http.StatusBadRequest:          errors.CodeInvalidInput,
		http.StatusUnauthorized:        errors.CodeUnauthorized,
		http.StatusForbidden:           errors.CodeForbidden,
		http.StatusNotFound:            errors.CodeNotFound,
		http.StatusConflict:            errors.CodeConflict,
		http.StatusInternalServerError: errors.CodeInternal,
		// xkmsd answers a typed 501 problem when admin storage is not
		// configured; 502 stays retryable as over REST and unix (#3207).
		http.StatusNotImplemented:     errors.CodeUnimplemented,
		http.StatusBadGateway:         errors.CodeUnavailable,
		http.StatusServiceUnavailable: errors.CodeUnavailable,
		http.StatusGatewayTimeout:     errors.CodeTimeout,
	} {
		body := []byte(`{"type":"urn:trusted-ca:error:whatever","detail":"d","status":0}`)
		if got := errors.Code(qt.parseACMEError("test", status, body)); got != want {
			t.Errorf("status %d: code = %v, want %v", status, got, want)
		}
	}
}
