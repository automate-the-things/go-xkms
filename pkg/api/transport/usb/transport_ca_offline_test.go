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

package usb

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestOfflineRoot_NotSupported proves neither offline-root call is served
// over USB.
func TestOfflineRoot_NotSupported(t *testing.T) {
	tr := &Transport{}
	resp, err := tr.OfflineSigningRequests(context.Background(), &transport.OfflineSigningRequestsRequest{})
	assert.Nil(t, resp)
	assert.ErrorIs(t, err, ErrNotSupported)

	imported, err := tr.ImportIssuedCA(context.Background(), &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	assert.Nil(t, imported)
	assert.ErrorIs(t, err, ErrNotSupported)
}
