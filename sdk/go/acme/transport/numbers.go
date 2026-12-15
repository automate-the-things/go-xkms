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

package transport

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
)

// DecodeJSON unmarshals data into v like json.Unmarshal, except that a
// number decoded into an interface{} stays a json.Number: account and
// order IDs are uint64, and one above 2^53 has no exact float64.
func DecodeJSON(data []byte, v interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.NewInvalidInput("transport.DecodeJSON", "unexpected data after the JSON value")
	}
	return nil
}

// ScalarString renders a decoded JSON scalar as a path or query value: a
// string as is and a number by its own digits. Any other value renders as
// "".
func ScalarString(v interface{}) string {
	switch val := v.(type) {
	case string:
		return val
	case json.Number:
		return val.String()
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	}
	return ""
}
