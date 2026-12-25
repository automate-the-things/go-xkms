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

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/internal/acmecredfiles"
)

// decodeStorageCredentialFiles applies the credential_files decoding rules
// the CLI also enforces: a mapping of key_file and secret_file string paths,
// with no null path and no unknown key. An absent block decodes to no files.
func decodeStorageCredentialFiles(raw interface{}) (StorageCredentialFiles, error) {
	keyFile, secretFile, err := acmecredfiles.Decode(raw)
	if err != nil {
		return StorageCredentialFiles{}, err
	}
	return StorageCredentialFiles{KeyFile: keyFile, SecretFile: secretFile}, nil
}

// UnmarshalYAML decodes the block with the shared credential_files rules.
func (f *StorageCredentialFiles) UnmarshalYAML(node *yaml.Node) error {
	var raw interface{}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	files, err := decodeStorageCredentialFiles(raw)
	if err != nil {
		return err
	}
	*f = files
	return nil
}

// UnmarshalJSON decodes the block with the shared credential_files rules.
func (f *StorageCredentialFiles) UnmarshalJSON(data []byte) error {
	var raw interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	files, err := decodeStorageCredentialFiles(raw)
	if err != nil {
		return err
	}
	*f = files
	return nil
}
