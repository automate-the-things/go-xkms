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

package service

import (
	"encoding/json"
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

var (
	// ErrStorageCredentialFilesType reports a storage.credential_files block
	// that is not a mapping, or a credential path that is null or not a
	// string.
	ErrStorageCredentialFilesType = errors.New("storage credential files: unsupported value type")
	// ErrStorageCredentialFilesUnknownKey reports a key inside
	// storage.credential_files that names no credential file.
	ErrStorageCredentialFilesUnknownKey = errors.New("storage credential files: unknown key")
)

// DecodeStorageCredentialFiles decodes a generic storage.credential_files
// value, as a YAML or JSON decoder into interface{} yields it. Absent (nil)
// means no credential files: the provider's default credential chain. A
// present block must be a mapping of key_file and secret_file string paths;
// an explicit null path, an unknown key or any other type is refused, so a
// malformed block never silently selects the default credentials.
func DecodeStorageCredentialFiles(raw interface{}) (StorageCredentialFiles, error) {
	var files StorageCredentialFiles
	if raw == nil {
		return files, nil
	}
	var entries map[string]interface{}
	switch block := raw.(type) {
	case map[string]interface{}:
		entries = block
	case map[interface{}]interface{}:
		entries = make(map[string]interface{}, len(block))
		for k, v := range block {
			entries[fmt.Sprint(k)] = v
		}
	default:
		return files, fmt.Errorf("%w: storage.credential_files is %s, want a mapping of key_file and secret_file paths",
			ErrStorageCredentialFilesType, credentialValueKind(raw))
	}
	for key, value := range entries {
		var field *string
		switch key {
		case "key_file":
			field = &files.KeyFile
		case "secret_file":
			field = &files.SecretFile
		default:
			return files, fmt.Errorf("%w: storage.credential_files.%s", ErrStorageCredentialFilesUnknownKey, key)
		}
		path, ok := value.(string)
		if !ok {
			return files, fmt.Errorf("%w: storage.credential_files.%s is %s, want a string path",
				ErrStorageCredentialFilesType, key, credentialValueKind(value))
		}
		*field = path
	}
	return files, nil
}

// UnmarshalYAML decodes the block with DecodeStorageCredentialFiles.
func (f *StorageCredentialFiles) UnmarshalYAML(node *yaml.Node) error {
	var raw interface{}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	files, err := DecodeStorageCredentialFiles(raw)
	if err != nil {
		return err
	}
	*f = files
	return nil
}

// UnmarshalJSON decodes the block with DecodeStorageCredentialFiles.
func (f *StorageCredentialFiles) UnmarshalJSON(data []byte) error {
	var raw interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	files, err := DecodeStorageCredentialFiles(raw)
	if err != nil {
		return err
	}
	*f = files
	return nil
}

// credentialValueKind names the YAML or JSON type of a decoded value.
func credentialValueKind(v interface{}) string {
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
