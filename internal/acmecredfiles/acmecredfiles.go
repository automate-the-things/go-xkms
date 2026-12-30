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

// Package acmecredfiles holds the decoding rules of the ACME client's
// storage.credential_files block, shared by pkg/acme/client/service and the
// trusted-acme-client CLI without making them part of either public API.
package acmecredfiles

import (
	"errors"
	"fmt"
)

// Key names of the credential paths inside storage.credential_files.
const (
	KeyFile    = "key_file"
	SecretFile = "secret_file"
)

var (
	// ErrType reports a storage.credential_files block that is not a
	// mapping, or a credential path that is null or not a string.
	ErrType = errors.New("storage credential files: unsupported value type")
	// ErrUnknownKey reports a key inside storage.credential_files that names
	// no credential file.
	ErrUnknownKey = errors.New("storage credential files: unknown key")
)

// Entries returns the mapping of a generic storage.credential_files value,
// as a YAML, JSON or TOML decoder into interface{} yields it, keyed by the
// names as written. Absent (nil) yields a nil map; any type other than a
// mapping is refused with ErrType.
func Entries(raw interface{}) (map[string]interface{}, error) {
	switch block := raw.(type) {
	case nil:
		return nil, nil
	case map[string]interface{}:
		entries := make(map[string]interface{}, len(block))
		for k, v := range block {
			entries[k] = v
		}
		return entries, nil
	case map[interface{}]interface{}:
		entries := make(map[string]interface{}, len(block))
		for k, v := range block {
			entries[fmt.Sprint(k)] = v
		}
		return entries, nil
	default:
		return nil, fmt.Errorf("%w: storage.credential_files is %s, want a mapping of key_file and secret_file paths",
			ErrType, Kind(raw))
	}
}

// Decode decodes a generic storage.credential_files value into its key_file
// and secret_file paths. Absent (nil) means no credential files: the
// provider's default credential chain. A present block must be a mapping of
// key_file and secret_file string paths; an explicit null path, an unknown
// key (key names are matched exactly) or any other type is refused, so a
// malformed block never silently selects the default credentials.
func Decode(raw interface{}) (keyFile, secretFile string, err error) {
	entries, err := Entries(raw)
	if err != nil {
		return "", "", err
	}
	for key, value := range entries {
		var field *string
		switch key {
		case KeyFile:
			field = &keyFile
		case SecretFile:
			field = &secretFile
		default:
			return "", "", fmt.Errorf("%w: storage.credential_files.%s", ErrUnknownKey, key)
		}
		path, ok := value.(string)
		if !ok {
			return "", "", fmt.Errorf("%w: storage.credential_files.%s is %s, want a string path",
				ErrType, key, Kind(value))
		}
		*field = path
	}
	return keyFile, secretFile, nil
}

// Kind names the YAML, JSON or TOML type of a decoded value.
func Kind(v interface{}) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return "a number"
	case []interface{}:
		return "a list"
	case map[string]interface{}, map[interface{}]interface{}:
		return "a mapping"
	default:
		return fmt.Sprintf("%T", v)
	}
}
