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

package testutil

import (
	"net/http/httptest"
	"testing"

	acmefake "github.com/jeremyhahn/go-xkms/internal/acmetestutil"
)

// FakeACMEDirectory is a minimal, in-process ACME v2 directory server used
// to drive golang.org/x/crypto/acme.Client-based flows (order creation,
// authorization, challenge acceptance, and finalization) end to end without
// implementing any CA business logic. It keeps the constructor and methods
// this package has always offered; the fake itself lives in
// internal/acmetestutil, whose test hooks stay internal to go-xkms.
type FakeACMEDirectory struct {
	*httptest.Server

	fake *acmefake.FakeACMEDirectory
}

// NewFakeACMEDirectory starts a FakeACMEDirectory offering challengeTypes on
// every authorization and returning certs (DER-encoded, leaf-first) from
// its single order's finalize/certificate endpoints. The server is closed
// automatically when t finishes.
func NewFakeACMEDirectory(t *testing.T, challengeTypes []string, certs [][]byte) *FakeACMEDirectory {
	t.Helper()
	fake := acmefake.NewFakeACMEDirectory(t, challengeTypes, certs)
	return &FakeACMEDirectory{Server: fake.Server, fake: fake}
}

// SetCertsFromCSR installs f as the source of finalize/cert response bodies,
// overriding the certs passed to NewFakeACMEDirectory. f receives the raw
// CSR bytes (DER, or a packed TCG-CSR-IDEVID for enroll-01) the client
// submitted to the finalize endpoint and returns the certificate chain
// (leaf-first) to serve back.
func (d *FakeACMEDirectory) SetCertsFromCSR(f func(csr []byte) ([][]byte, error)) {
	d.fake.SetCertsFromCSR(f)
}

// DirectoryURL returns the URL client.Config.DirectoryURL expects.
func (d *FakeACMEDirectory) DirectoryURL() string {
	return d.fake.DirectoryURL()
}
