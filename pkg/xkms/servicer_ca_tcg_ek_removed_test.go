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

package xkms

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
)

// TestNoEKIssuanceOnTheServicer proves the service every API transport
// (REST, gRPC, MCP, QUIC, unix, embedded) dispatches to has no EK issuance
// operation, and the TCG CA it reaches carries none, so a caller holding
// certs:issue cannot obtain an EK certificate through any API surface
// (go-xkms#2876, owner ruling 1965).
//
// TCG EK Credential Profile for TPM Family 2.0, Version 2.6, §2.2: the
// issuer of an EK credential must satisfy itself that the EK is resident in
// a genuine TPM before it signs the credential. A certs:issue caller submits
// a bare public key with no evidence, so the server cannot satisfy that rule;
// EK certificates come only from ACME endorse-01 and the platform's own
// in-process CA.IssueEKCertificate path.
func TestNoEKIssuanceOnTheServicer(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeOf(&XKMSService{}),
		reflect.TypeOf((*transport.TCGCAServicer)(nil)).Elem(),
		reflect.TypeOf((*transport.TCGCAService)(nil)).Elem(),
		reflect.TypeOf((*provider.TCGCA)(nil)).Elem(),
	} {
		for _, name := range []string{"IssueEKCertificate", "IssueEKCertificateRaw"} {
			_, found := typ.MethodByName(name)
			assert.False(t, found, "%s must not carry %s", typ, name)
		}
	}
}
