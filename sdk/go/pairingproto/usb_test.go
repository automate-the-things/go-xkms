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

package pairingproto_test

import (
	"reflect"
	"testing"
	"time"

	pkg "github.com/jeremyhahn/go-xkms/pkg/pairingproto"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// The SDK USB transport satisfies the SDK Transport interface.
var _ pairingproto.Transport = (*pairingproto.USBTransport)(nil)

// TestUSBAliases_AreIdenticalToPkg asserts that each USB name the SDK
// exports is the pkg/pairingproto symbol itself, not a copy.
func TestUSBAliases_AreIdenticalToPkg(t *testing.T) {
	if reflect.TypeOf(pairingproto.USBTransport{}) != reflect.TypeOf(pkg.USBTransport{}) {
		t.Error("pairingproto.USBTransport is not pkg.USBTransport")
	}
	if reflect.TypeOf(pairingproto.USBTransportConfig{}) != reflect.TypeOf(pkg.USBTransportConfig{}) {
		t.Error("pairingproto.USBTransportConfig is not pkg.USBTransportConfig")
	}

	funcs := map[string][2]any{
		"DefaultUSBTransportConfig": {pairingproto.DefaultUSBTransportConfig, pkg.DefaultUSBTransportConfig},
		"NewUSBTransport":           {pairingproto.NewUSBTransport, pkg.NewUSBTransport},
	}
	for name, v := range funcs {
		if reflect.ValueOf(v[0]).Pointer() != reflect.ValueOf(v[1]).Pointer() {
			t.Errorf("pairingproto.%s is not pkg.%s", name, name)
		}
	}

	if pairingproto.ErrUSBUnavailable != pkg.ErrUSBUnavailable {
		t.Error("pairingproto.ErrUSBUnavailable is not pkg.ErrUSBUnavailable")
	}

	strs := map[string][2]string{
		"XKeyAOAManufacturer": {pairingproto.XKeyAOAManufacturer, pkg.XKeyAOAManufacturer},
		"XKeyAOAModel":        {pairingproto.XKeyAOAModel, pkg.XKeyAOAModel},
		"XKeyAOADescription":  {pairingproto.XKeyAOADescription, pkg.XKeyAOADescription},
		"XKeyAOAVersion":      {pairingproto.XKeyAOAVersion, pkg.XKeyAOAVersion},
	}
	for name, v := range strs {
		if v[0] != v[1] {
			t.Errorf("pairingproto.%s = %q, want %q", name, v[0], v[1])
		}
	}
}

// TestDefaultUSBTransportConfig pins the defaults both the real and the stub
// transport return.
func TestDefaultUSBTransportConfig(t *testing.T) {
	cfg := pairingproto.DefaultUSBTransportConfig()
	if cfg == nil {
		t.Fatal("DefaultUSBTransportConfig() = nil")
	}
	if cfg.OperationTimeout != 60*time.Second {
		t.Errorf("OperationTimeout = %v, want 60s", cfg.OperationTimeout)
	}
	if cfg.Logger == nil {
		t.Error("Logger = nil, want a logger")
	}
}
