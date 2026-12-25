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

// Package client provides shared utilities for ACME SDK client implementations.
package client

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// MapResponse converts a transport response to a typed response struct.
// It extracts the parsed data from the transport response and decodes it
// into the target struct using JSON re-marshaling for transport-agnostic
// type conversion.
func MapResponse(raw interface{}, target interface{}) error {
	if raw == nil {
		return errors.NewInternal("client.MapResponse", "nil response from transport")
	}
	if target == nil {
		return errors.NewInvalidInput("client.MapResponse", "nil target for response mapping")
	}

	data := extractData(raw)
	if data == nil {
		return errors.NewInternal("client.MapResponse", "no data in transport response")
	}

	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return errors.Wrap(err, errors.CodeInternal, "client.MapResponse",
			"failed to marshal response data")
	}

	if err := json.Unmarshal(jsonBytes, target); err != nil {
		return errors.Wrap(err, errors.CodeInternal, "client.MapResponse",
			"failed to unmarshal response into target")
	}

	return nil
}

// ExtractNonce extracts the nonce from a transport response if available.
func ExtractNonce(raw interface{}) string {
	if raw == nil {
		return ""
	}

	m := marshalToMap(raw)
	if m == nil {
		return ""
	}

	if n, ok := m["Nonce"].(string); ok {
		return n
	}
	if n, ok := m["nonce"].(string); ok {
		return n
	}

	return ""
}

// ExtractLocation extracts the location URL from a transport response if available.
func ExtractLocation(raw interface{}) string {
	if raw == nil {
		return ""
	}

	m := marshalToMap(raw)
	if m == nil {
		return ""
	}

	if l, ok := m["Location"].(string); ok {
		return l
	}
	if l, ok := m["location"].(string); ok {
		return l
	}

	return ""
}

// ExtractBody extracts the raw body bytes from a transport response if available.
func ExtractBody(raw interface{}) []byte {
	if raw == nil {
		return nil
	}

	m := marshalToMap(raw)
	if m == nil {
		return nil
	}

	// A transport struct's []byte body is base64 text after the round trip.
	if _, ok := raw.(map[string]interface{}); !ok {
		b, ok := m["Body"].(string)
		if !ok {
			return nil
		}
		body, err := base64.StdEncoding.DecodeString(b)
		if err != nil {
			return nil
		}
		return body
	}

	// A plain map holds the body as it is.
	if b, ok := m["Body"].(string); ok {
		return []byte(b)
	}
	if b, ok := m["body"].(string); ok {
		return []byte(b)
	}

	return nil
}

// IsPEMResponse returns true if the transport response contains PEM data.
func IsPEMResponse(raw interface{}) bool {
	if raw == nil {
		return false
	}

	m := marshalToMap(raw)
	if m == nil {
		return false
	}

	if isPEM, ok := m["IsPEM"].(bool); ok {
		return isPEM
	}
	if isPEM, ok := m["isPEM"].(bool); ok {
		return isPEM
	}

	// The unix transport's envelope has no such mark, only the content type.
	return strings.Contains(ExtractHeaders(raw).Get("Content-Type"), "application/pem")
}

// ExtractLinks extracts Link header URLs from a transport response.
func ExtractLinks(raw interface{}) []string {
	if raw == nil {
		return nil
	}

	m := marshalToMap(raw)
	if m == nil {
		return nil
	}

	// Extract headers map and parse Link header values
	headersRaw, ok := m["Headers"]
	if !ok {
		headersRaw, ok = m["headers"]
		if !ok {
			return nil
		}
	}

	headersMap, ok := headersRaw.(map[string]interface{})
	if !ok {
		return nil
	}

	linkValues, ok := headersMap["Link"]
	if !ok {
		return nil
	}

	linkSlice, ok := linkValues.([]interface{})
	if !ok {
		return nil
	}

	var links []string
	for _, v := range linkSlice {
		if s, ok := v.(string); ok {
			links = append(links, parseLinkURL(s))
		}
	}

	return links
}

// ExtractStatusCode extracts the HTTP status code from a transport response.
func ExtractStatusCode(raw interface{}) int {
	if raw == nil {
		return 0
	}

	m := marshalToMap(raw)
	if m == nil {
		return 0
	}

	if sc, ok := m["StatusCode"].(json.Number); ok {
		if code, err := sc.Int64(); err == nil {
			return int(code)
		}
	}
	if sc, ok := m["StatusCode"].(float64); ok {
		return int(sc)
	}
	if sc, ok := m["statusCode"].(float64); ok {
		return int(sc)
	}

	return 0
}

// ExtractHeaders extracts HTTP headers from a transport response.
func ExtractHeaders(raw interface{}) http.Header {
	if raw == nil {
		return nil
	}

	m := marshalToMap(raw)
	if m == nil {
		return nil
	}

	headersRaw, ok := m["Headers"]
	if !ok {
		headersRaw, ok = m["headers"]
		if !ok {
			return nil
		}
	}

	headersMap, ok := headersRaw.(map[string]interface{})
	if !ok {
		return nil
	}

	headers := make(http.Header)
	for key, val := range headersMap {
		if arr, ok := val.([]interface{}); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					headers.Add(key, s)
				}
			}
		}
	}

	return headers
}

// wrapperKeys name the resource object inside the typed replies of the QUIC
// and embedded transports, such as {"account": {...}, "nonce": "..."}.
var wrapperKeys = []string{
	"directory", "account", "order", "authorization", "challenge", "certificate",
}

// extractData extracts the resource object from a transport response:
//
//   - the parsed Data of a response that carries it,
//   - otherwise the JSON object in the body of a transport envelope,
//   - otherwise the resource inside a typed wrapper,
//   - otherwise the reply itself, when it is the resource.
//
// It returns nil when an envelope or a wrapper holds no resource, so its own
// fields are never mistaken for one.
func extractData(raw interface{}) map[string]interface{} {
	m := marshalToMap(raw)
	if m == nil {
		return nil
	}

	// If there's a Data field (REST Response), prefer that
	if data, ok := m["Data"].(map[string]interface{}); ok {
		return data
	}
	if data, ok := m["data"].(map[string]interface{}); ok {
		return data
	}

	// A reply that is itself a plain map is the resource.
	if _, ok := raw.(map[string]interface{}); ok {
		return m
	}

	if _, ok := m["StatusCode"]; ok {
		return decodeObject(ExtractBody(raw))
	}

	for _, key := range wrapperKeys {
		switch value, ok := m[key]; v := value.(type) {
		case map[string]interface{}:
			return v
		case nil:
			if ok {
				return nil
			}
		}
	}

	return m
}

// decodeObject decodes a JSON object, and returns nil for anything else.
func decodeObject(body []byte) map[string]interface{} {
	var object map[string]interface{}
	if err := transport.DecodeJSON(body, &object); err != nil {
		return nil
	}
	return object
}

// marshalToMap converts an arbitrary struct to a map via JSON round-trip.
// Numbers keep their digits: they arrive as json.Number, not float64.
func marshalToMap(v interface{}) map[string]interface{} {
	if v == nil {
		return nil
	}

	// Fast path for map types
	if m, ok := v.(map[string]interface{}); ok {
		return m
	}

	jsonBytes, err := json.Marshal(v)
	if err != nil {
		return nil
	}

	return decodeObject(jsonBytes)
}

// parseLinkURL extracts the URL from a Link header value.
// Link header format: <url>; rel="relation"
func parseLinkURL(link string) string {
	link = strings.TrimSpace(link)
	if len(link) == 0 {
		return ""
	}

	start := strings.IndexByte(link, '<')
	end := strings.IndexByte(link, '>')
	if start >= 0 && end > start {
		return link[start+1 : end]
	}

	return link
}
