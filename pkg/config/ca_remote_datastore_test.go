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

package config

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// TestValidate_CAWithRemoteDatastoreIsRefused pins that validation refuses a
// CA beside a remote datastore: the CA's transparency log lives on the
// go-qrdb node this process hosts, and a remote datastore hosts none, so the
// server could only fail later in its start (#3983).
func TestValidate_CAWithRemoteDatastoreIsRefused(t *testing.T) {
	newConfig := func(mode string, caConfig *ca.MultiIdentityCAConfig) *Config {
		return &Config{
			Protocols: ProtocolsConfig{Noise: true},
			Server:    ServerConfig{NoisePort: 9000},
			Logging:   LoggingConfig{Level: "info", Format: "json"},
			Datastore: DatastoreConfig{
				Mode:   mode,
				Path:   "/data",
				Remote: DatastoreRemoteConfig{Address: "https://qrdb.example.com:63002", Transport: "rest"},
			},
			Default:  "pkcs8",
			Backends: BackendsConfig{PKCS8: &PKCS8Config{Enabled: true, Path: "/data/pkcs8"}},
			CA:       caConfig,
		}
	}

	for _, mode := range []string{"remote", "Remote"} {
		err := newConfig(mode, &ca.MultiIdentityCAConfig{}).Validate()
		var msg *errs.Message
		require.ErrorAs(t, err, &msg, "mode %q", mode)
		require.Contains(t, msg.Msg, "ca ")
		require.Contains(t, msg.Msg, `datastore.mode "remote"`)
	}

	// Each setting alone is accepted.
	require.NoError(t, newConfig("remote", nil).Validate())
	require.NoError(t, newConfig("standalone", &ca.MultiIdentityCAConfig{}).Validate())
}
