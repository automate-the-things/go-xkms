// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package truststore

import (
	"crypto/x509"
	"errors"
	"fmt"
)

// ErrNoHardwareRoot reports a trust store that holds no hardware-root anchor,
// so no hardware evidence can be trusted.
var ErrNoHardwareRoot = errors.New("truststore: no hardware-root anchor")

// HardwareRoots returns the anchors of purpose hardware-root: the roots that
// endorse-01 hardware evidence must chain to. An empty set is an error, so a
// caller never verifies evidence against no anchors at all.
func HardwareRoots(store PurposeLister) ([]*x509.Certificate, error) {
	if store == nil {
		return nil, ErrNoHardwareRoot
	}
	roots, err := store.CertificatesByPurpose(PurposeHardwareRoot)
	if err != nil {
		return nil, fmt.Errorf("truststore: hardware roots: %w", err)
	}
	if len(roots) == 0 {
		return nil, ErrNoHardwareRoot
	}
	return roots, nil
}
