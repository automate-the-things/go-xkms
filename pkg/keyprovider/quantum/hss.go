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

package quantum

import (
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/quantum/hsslms"
)

// HSSPublicKey is an HSS/LMS public key. There is no private key type beside
// it: SP 800-208 allows HSS/LMS signing only in a hardware module that keeps
// the index of the next one-time key, and this backend is software.
type HSSPublicKey struct {
	// Algorithm is hsslms.AlgorithmName.
	Algorithm string

	// Key is the RFC 8554 encoding of the key.
	Key []byte
}

// HSS returns the key as an hsslms public key, which hsslms.Verify takes. It
// refuses another algorithm name, an encoding that is not an HSS public key,
// and, with hsslms.ErrFIPSMode in the chain, every key in FIPS mode.
func (pk *HSSPublicKey) HSS() (*hsslms.PublicKey, error) {
	if pk == nil {
		return nil, ErrNotInitialized
	}
	if pk.Algorithm != hsslms.AlgorithmName {
		return nil, &errs.Detail{Err: ErrUnsupportedAlgorithm, Detail: pk.Algorithm}
	}
	key, err := hsslms.ParsePublicKey(pk.Key)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrUnsupportedAlgorithm, Detail: "invalid " + pk.Algorithm + " public key", Cause: err}
	}
	return key, nil
}
