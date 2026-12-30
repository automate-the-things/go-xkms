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

package pairingproto

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The AOA constants and IsAOADevice carry no build tag: they need neither
// cgo nor libusb, so these tests run in every build.

func TestIsAOADevice(t *testing.T) {
	tests := []struct {
		name      string
		vendorID  uint16
		productID uint16
		expected  bool
	}{
		{
			name:      "AOA device without ADB",
			vendorID:  AOAVendorID,
			productID: AOAProductID,
			expected:  true,
		},
		{
			name:      "AOA device with ADB",
			vendorID:  AOAVendorID,
			productID: AOAProductIDADB,
			expected:  true,
		},
		{
			name:      "non-AOA Google device",
			vendorID:  AOAVendorID,
			productID: 0x4EE1,
			expected:  false,
		},
		{
			name:      "non-Google device",
			vendorID:  0x04E8, // Samsung
			productID: 0x6860,
			expected:  false,
		},
		{
			name:      "zero values",
			vendorID:  0,
			productID: 0,
			expected:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := IsAOADevice(tc.vendorID, tc.productID)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestAOAConstants(t *testing.T) {
	// Verify AOA constants match the Android USB Accessory Mode specification.
	assert.Equal(t, uint16(0x18D1), uint16(AOAVendorID))
	assert.Equal(t, uint16(0x2D00), uint16(AOAProductID))
	assert.Equal(t, uint16(0x2D01), uint16(AOAProductIDADB))

	// Verify xKey identification strings match usb_accessory_filter.xml.
	assert.Equal(t, "xKey", XKeyAOAManufacturer)
	assert.Equal(t, "Desktop", XKeyAOAModel)
	assert.Equal(t, "xKey Desktop Security Key Client", XKeyAOADescription)
	assert.Equal(t, "1.0", XKeyAOAVersion)
}
