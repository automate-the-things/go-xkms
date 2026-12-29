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

package server

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestEnsureTLSServerCert_ValidityPeriod restarts with a TLS server
// certificate that has the configured names, each of them twice, and its own
// key: it is kept while it is valid and replaced once it has expired, whether
// the server finds it in its backend or only in the CA's store
// (go-xkms#3061).
func TestEnsureTLSServerCert_ValidityPeriod(t *testing.T) {
	for name, tc := range map[string]struct {
		inBackend bool
		left      time.Duration // from now to the end of the certificate
		kept      bool
	}{
		"backend, expired":  {inBackend: true, left: -time.Minute},
		"backend, valid":    {inBackend: true, left: time.Hour, kept: true},
		"CA store, expired": {left: -time.Minute},
		"CA store, valid":   {left: time.Hour, kept: true},
		"backend, not yet":  {inBackend: true, left: 48 * time.Hour},
		"CA store, not yet": {left: 48 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			s, issuer := newRemoteKeyServer(t)
			dns, ips := s.serverCertSANs("test-cn", false)
			sans := &ca.SubjectAlternativeNames{DNS: append(dns, dns...)}
			for _, ip := range append(ips, ips...) {
				sans.IPs = append(sans.IPs, ip.String())
			}
			stored, err := certForKeyUntil(issuer.backend.key, sans, time.Now().Add(tc.left))
			require.NoError(t, err)
			issuer.stored, issuer.backend.record = stored, true
			if tc.inBackend {
				issuer.backend.cert = stored
			}

			require.NoError(t, s.ensureTLSServerCert(issuer, types.StoreAWSKMS))
			requireServes(t, issuer)
			require.Equal(t, tc.kept, stored.Equal(issuer.stored), "whether the certificate is kept")
			require.True(t, withinValidity(issuer.stored, time.Now()), "the served certificate is valid")
		})
	}
}
