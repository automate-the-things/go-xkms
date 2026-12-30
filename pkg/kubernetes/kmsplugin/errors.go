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

//go:build kubernetes

package kmsplugin

import "errors"

var (
	// ErrConfig reports a configuration the plugin cannot serve: no client,
	// or a key name that is empty or not a go-xkms key name.
	ErrConfig = errors.New("kmsplugin: invalid configuration")

	// ErrMalformedKeyID reports a key_id that is not "<key>/<version>" with
	// a go-xkms key name and a version from 1 to 4294967295 in decimal.
	ErrMalformedKeyID = errors.New("kmsplugin: malformed key_id")

	// ErrMalformedCiphertext reports a ciphertext that is not in the
	// plugin's format: an unknown format byte or nonce mode, a field of the
	// wrong length, or bytes missing or left over.
	ErrMalformedCiphertext = errors.New("kmsplugin: malformed ciphertext")

	// ErrKeyNotListed reports a key_id naming a key the configuration does
	// not allow to decrypt: neither the encryption key nor a listed older
	// key.
	ErrKeyNotListed = errors.New("kmsplugin: key is not listed for decryption")

	// ErrNotAEAD reports a key whose algorithm is not an AEAD. The plugin
	// neither seals nor opens under one.
	ErrNotAEAD = errors.New("kmsplugin: not an AEAD key")

	// ErrAnnotations reports a decrypt request carrying annotations. The
	// plugin sends none, so a ciphertext that comes back with some is not
	// one it produced unchanged.
	ErrAnnotations = errors.New("kmsplugin: annotations were not sent by this plugin")

	// ErrLimit reports a ciphertext or key_id that would reach the KMS v2
	// limit of 1 kB, which the API server refuses.
	ErrLimit = errors.New("kmsplugin: over the KMS v2 size limit")

	// ErrEmptyPlaintext reports an encrypt request with nothing to encrypt.
	ErrEmptyPlaintext = errors.New("kmsplugin: empty plaintext")

	// ErrKeyService reports an answer from go-xkms the plugin cannot use:
	// no key version, or no nonce or tag for an AEAD ciphertext.
	ErrKeyService = errors.New("kmsplugin: unusable answer from the key service")
)
