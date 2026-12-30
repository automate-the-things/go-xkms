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

// Package firstbootca supplies the CA configuration a test node needs to
// finish go-qrdb v0.59's first boot. Without a CA the node binds no admin
// certificate and stays "awaiting admin credential", serving no data plane.
//
// It lives apart from pkg/testutil because pkg/ca's own tests import
// pkg/testutil, so pkg/testutil cannot import pkg/ca.
package firstbootca

import (
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Config returns a single self-signed ECDSA P-256 root CA identity, named
// commonName, from which first boot issues and binds the admin certificate.
// Each call returns a fresh value the caller may extend.
func Config(commonName string) *ca.MultiIdentityCAConfig {
	return &ca.MultiIdentityCAConfig{
		SelectedCA:          0,
		DefaultValidityDays: 365,
		Identity: []ca.Identity{{
			IsRoot:  true,
			Valid:   1,
			Subject: ca.Subject{CommonName: commonName, Organization: "go-xkms", Country: "US"},
			Keys: []*types.KeyConfig{{
				KeyAlgorithm: types.AlgorithmECDSA,
				ECCConfig:    &types.ECCConfig{Curve: types.CurveP256},
			}},
		}},
	}
}
