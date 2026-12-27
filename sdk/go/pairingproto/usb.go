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
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// USB accessory transport.
//
// This is the raw transport of pkg/pairingproto over the Android Open
// Accessory (AOA) protocol: it frames messages on the USB bulk endpoints and
// does not encrypt or authenticate them. The caller runs the Noise handshake
// (PerformHandshake) over it. The encrypted USB transport is
// sdk/go/transport/usb.
//
// The real transport is compiled with the build tag usb and needs cgo and
// libusb. Without the tag the same names exist, NewUSBTransport returns nil
// and ErrUSBUnavailable (match it with errors.Is), and every operation of a
// USBTransport returns ErrUSBUnavailable.

type (
	// USBTransport is the raw AOA USB transport of pkg/pairingproto. It
	// implements Transport. With the build tag usb it is the libusb
	// transport; without it, a stand-in whose every operation returns
	// ErrUSBUnavailable.
	USBTransport = pairingproto.USBTransport

	// USBTransportConfig configures a USBTransport: the per-operation
	// timeout and the logger.
	USBTransportConfig = pairingproto.USBTransportConfig
)

// Accessory identification strings the host sends during AOA setup. They
// must match usb_accessory_filter.xml in the Android app.
const (
	// XKeyAOAManufacturer is the accessory manufacturer string.
	XKeyAOAManufacturer = pairingproto.XKeyAOAManufacturer

	// XKeyAOAModel is the accessory model string.
	XKeyAOAModel = pairingproto.XKeyAOAModel

	// XKeyAOADescription is the accessory description string.
	XKeyAOADescription = pairingproto.XKeyAOADescription

	// XKeyAOAVersion is the accessory version string.
	XKeyAOAVersion = pairingproto.XKeyAOAVersion
)

var (
	// DefaultUSBTransportConfig returns the default USBTransportConfig.
	DefaultUSBTransportConfig = pairingproto.DefaultUSBTransportConfig // func() *USBTransportConfig

	// NewUSBTransport returns a disconnected USBTransport (nil config means
	// DefaultUSBTransportConfig); call Connect, then run the Noise handshake
	// over it. Without the build tag usb it returns nil and ErrUSBUnavailable.
	NewUSBTransport = pairingproto.NewUSBTransport // func(*USBTransportConfig) (*USBTransport, error)

	// ErrUSBUnavailable is returned by NewUSBTransport and by every
	// USBTransport operation in a build without the tag usb. Match it with
	// errors.Is.
	ErrUSBUnavailable = pairingproto.ErrUSBUnavailable
)
