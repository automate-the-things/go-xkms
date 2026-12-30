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

package types

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestKeyCustodyReport_Validate: a report states all four properties, each
// inside its vocabulary, or it is refused.
func TestKeyCustodyReport_Validate(t *testing.T) {
	valid := KeyCustodyReport{
		StorageClass:  StorageLocalHardware,
		Locality:      KeyLocalityAttachedDevice,
		Exportability: KeyNonExportable,
		Module:        ModuleIdentity{Vendor: "vendor"},
	}
	require.NoError(t, valid.Validate())

	// The vocabulary is spelled out: these strings are the claims' values.
	for _, v := range []StorageClass{"local-hardware", "local-firmware", "confidential-guest", "cloud-kms", "cloud-hsm", "software"} {
		r := valid
		r.StorageClass = v
		require.NoError(t, r.Validate(), "storage class %q", v)
	}
	for _, v := range []KeyLocality{"same-host", "attached-device", "remote-service", "external-service", "unknown"} {
		r := valid
		r.Locality = v
		require.NoError(t, r.Validate(), "locality %q", v)
	}
	for _, v := range []KeyExportability{"exportable", "non-exportable", "unknown"} {
		r := valid
		r.Exportability = v
		require.NoError(t, r.Validate(), "exportability %q", v)
	}
	// One field the backend could read identifies the module.
	for _, m := range []ModuleIdentity{
		{Vendor: "v"}, {Model: "m"}, {FirmwareVersion: "1"}, {Serial: "s"}, {Provider: "p"}, {Region: "r"}, {KeyStore: "k"},
	} {
		r := valid
		r.Module = m
		require.NoError(t, r.Validate(), "module %+v", m)
	}

	for _, tc := range []struct {
		name   string
		edit   func(*KeyCustodyReport)
		detail string
	}{
		{"zero report", func(r *KeyCustodyReport) { *r = KeyCustodyReport{} }, "storage class"},
		{"no storage class", func(r *KeyCustodyReport) { r.StorageClass = "" }, "storage class"},
		{"unknown storage class", func(r *KeyCustodyReport) { r.StorageClass = "unknown" }, "storage class"},
		{"storage class in another case", func(r *KeyCustodyReport) { r.StorageClass = "Local-Hardware" }, "storage class"},
		{"no locality", func(r *KeyCustodyReport) { r.Locality = "" }, "locality"},
		{"locality outside the vocabulary", func(r *KeyCustodyReport) { r.Locality = "nearby" }, "locality"},
		{"no exportability", func(r *KeyCustodyReport) { r.Exportability = "" }, "exportability"},
		{"exportability outside the vocabulary", func(r *KeyCustodyReport) { r.Exportability = "sealed" }, "exportability"},
		{"no module identity", func(r *KeyCustodyReport) { r.Module = ModuleIdentity{} }, "module identity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := valid
			tc.edit(&r)
			err := r.Validate()
			require.ErrorIs(t, err, ErrInvalidKeyCustodyReport)
			require.ErrorContains(t, err, tc.detail)
		})
	}
}
