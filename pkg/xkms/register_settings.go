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

package xkms

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"reflect"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// settingsReader reads the settings map a built-in backend factory receives:
// the keys of the backend's xkmsd block as a decoded YAML or JSON document
// holds them, and the objects the host puts beside them.
//
// A setting that is absent or null reads as its zero value, as in the block. A
// value of another type is never replaced by a default: the first one is kept
// in err, which the factory checks before it uses what it read. Errors name the
// setting and the type found, never the value.
type settingsReader struct {
	config map[string]interface{}
	name   BackendType
	err    error
}

func readSettings(config map[string]interface{}, name BackendType) *settingsReader {
	return &settingsReader{config: config, name: name}
}

// fail keeps err unless an earlier setting already failed.
func (r *settingsReader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

// refuse reports that the setting key does not hold a want.
func (r *settingsReader) refuse(key, want string, got interface{}) {
	r.fail(&errs.Detail{
		Err:    ErrInvalidBackendConfigValue,
		Detail: fmt.Sprintf("%s: %s must be a %s, got %T", r.name, key, want, got),
	})
}

// text reads a string setting.
func (r *settingsReader) text(key string) string {
	v := r.config[key]
	s, ok := v.(string)
	if !ok && v != nil {
		r.refuse(key, "string", v)
	}
	return s
}

// flag reads a bool setting.
func (r *settingsReader) flag(key string) bool {
	v := r.config[key]
	b, ok := v.(bool)
	if !ok && v != nil {
		r.refuse(key, "bool", v)
	}
	return b
}

// integer reads a whole number from low to high.
func (r *settingsReader) integer(key string, low, high int64) int64 {
	v := r.config[key]
	if v == nil {
		return 0
	}
	n, ok := wholeNumber(v)
	if !ok {
		r.refuse(key, "whole number", v)
		return 0
	}
	if n < low || n > high {
		r.fail(&errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: fmt.Sprintf("%s: %s must be from %d to %d, got %d", r.name, key, low, high, n),
		})
		return 0
	}
	return n
}

// count reads a whole number that fits an int.
func (r *settingsReader) count(key string) int {
	return int(r.integer(key, math.MinInt, math.MaxInt))
}

// texts reads a list of strings.
func (r *settingsReader) texts(key string) []string {
	switch v := r.config[key].(type) {
	case nil:
		return nil
	case []string:
		return v
	case []interface{}:
		list := make([]string, len(v))
		for i, item := range v {
			s, ok := item.(string)
			if !ok {
				r.refuse(fmt.Sprintf("%s[%d]", key, i), "string", item)
				return nil
			}
			list[i] = s
		}
		return list
	default:
		r.refuse(key, "list of strings", v)
		return nil
	}
}

// pcrs reads a platform PCR set and refuses one PCRSet.Validate refuses, as the
// block does when it is decoded.
func (r *settingsReader) pcrs(key string) pkgtpm2.PCRSet {
	var set pkgtpm2.PCRSet
	switch v := r.config[key].(type) {
	case nil:
		return nil
	case pkgtpm2.PCRSet:
		set = v
	case []uint:
		set = v
	case []interface{}:
		set = make(pkgtpm2.PCRSet, len(v))
		for i, item := range v {
			n, ok := wholeNumber(item)
			if !ok || n < 0 {
				r.refuse(fmt.Sprintf("%s[%d]", key, i), "PCR index", item)
				return nil
			}
			set[i] = uint(n)
		}
	default:
		r.refuse(key, "list of PCR indexes", v)
		return nil
	}
	if set == nil {
		return nil
	}
	if err := set.Validate(); err != nil {
		r.fail(&errs.Wrapped{Msg: fmt.Sprintf("%s: %s", r.name, key), Err: err})
		return nil
	}
	return set
}

// secret reads a secret setting, nil when it is not configured. A plain string
// is refused: nothing can clear it. The value stays the host's.
func (r *settingsReader) secret(key string) *types.SecretValue {
	v := r.config[key]
	s, ok := v.(*types.SecretValue)
	if !ok && v != nil {
		r.refuse(key, "*types.SecretValue", v)
	}
	return s
}

// secretText reads a secret setting for a backend whose configuration holds it
// as a string.
func (r *settingsReader) secretText(key string) string {
	value, err := types.SecretValueBytes(context.Background(), r.secret(key))
	defer clear(value)
	if err != nil {
		r.fail(&errs.Wrapped{Msg: fmt.Sprintf("%s: %s", r.name, key), Err: err})
		return ""
	}
	return string(value)
}

// storageOrMemory reads a datastore handle, and returns a new in-memory one
// when the entry is absent.
func (r *settingsReader) storageOrMemory(key string) storage.Backend {
	if backend, ok := hostObject[storage.Backend](r, key); ok {
		return backend
	}
	return storage.New()
}

// hostObject reads an object the host puts beside the block and reports whether
// it is there. An entry that is nil, a nil pointer included, or of another type
// is refused: leaving it out would make the backend run without the object the
// host meant it to have.
func hostObject[T any](r *settingsReader, key string) (T, bool) {
	var none T
	v, present := r.config[key]
	if !present {
		return none, false
	}
	object, ok := v.(T)
	if !ok {
		r.refuse(key, reflect.TypeFor[T]().String(), v)
		return none, false
	}
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Pointer && rv.IsNil() {
		r.fail(&errs.Detail{
			Err:    ErrInvalidBackendConfigValue,
			Detail: fmt.Sprintf("%s: %s must not be nil, got a nil %T", r.name, key, v),
		})
		return none, false
	}
	return object, true
}

// wholeNumber converts the types a decoded YAML or JSON number has. JSON reads
// every number as a float64 unless the decoder keeps json.Number, so a float64
// without a fraction is a whole number.
func wholeNumber(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		return int64(n), uint64(n) <= math.MaxInt64
	case uint32:
		return int64(n), true
	case uint64:
		return int64(n), n <= math.MaxInt64
	case float64:
		// 2^53 is the last float64 before whole numbers are skipped.
		if n != math.Trunc(n) || math.Abs(n) > 1<<53 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		return wholeJSONNumber(string(n))
	default:
		return 0, false
	}
}

// wholeJSONNumber reads the text of a JSON number that is whole, in any spelling
// JSON has for it: 2, 2.0, 2e0 and 20e-1 are the same number. It works on the
// digits, so nothing is rounded, and the exponent never sets the amount of work.
func wholeJSONNumber(text string) (int64, bool) {
	// Valid also takes other JSON values and space around them; the digits
	// below refuse those.
	if !json.Valid([]byte(text)) {
		return 0, false
	}
	mantissa, exponent, hasExponent := strings.Cut(strings.ToLower(text), "e")
	digits, negative := strings.CutPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(digits, ".")
	digits = strings.TrimLeft(whole+fraction, "0")
	if strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	if digits == "" {
		return 0, true
	}
	shift := 0
	if hasExponent {
		var err error
		if shift, err = strconv.Atoi(exponent); err != nil {
			return 0, false
		}
	}
	significant := strings.TrimRight(digits, "0")
	// The number is significant with zeros zeros after it. An int64 has at most
	// 19 digits; the bounds also keep the sums from overflowing.
	const maxDigits = 19
	if shift < -len(text) || shift > len(text)+maxDigits {
		return 0, false
	}
	zeros := shift - len(fraction) + len(digits) - len(significant)
	if zeros < 0 || len(significant)+zeros > maxDigits {
		return 0, false
	}
	significant += strings.Repeat("0", zeros)
	if negative {
		significant = "-" + significant
	}
	i, err := strconv.ParseInt(significant, 10, 64)
	return i, err == nil
}

// withoutSealCredentialName returns config without a "credential_source" that
// is the name an xkmsd block has there. The name tells the node seal and the
// platform store where their credential is; the backend itself never reads it.
// A null counts as left out, as every null setting of a block does. Any other
// value stays, a nil pointer included, for cloudCredentialSource to take or
// refuse.
func withoutSealCredentialName(config map[string]interface{}) map[string]interface{} {
	switch config["credential_source"] {
	case nil, "", "instance", "preseal":
		own := maps.Clone(config)
		delete(own, "credential_source")
		return own
	default:
		return config
	}
}
