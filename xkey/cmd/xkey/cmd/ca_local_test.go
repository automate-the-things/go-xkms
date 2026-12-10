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

package cmd

import (
	"context"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

func TestCALocal_IssueRevokeCRLRoundTrip(t *testing.T) {
	ctx := context.Background()
	client, closeStore, err := openLocalCA(ctx, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, closeStore()) })

	info, err := client.GetCACertificate(ctx, &transport.GetCACertificateRequest{})
	require.NoError(t, err)
	assert.True(t, info.IsCA, "the local root is a CA")

	issued, err := client.IssueCertificate(ctx, &transport.IssueCertificateRequest{
		Profile:    "server",
		CommonName: "local.example.test",
		SANs:       []string{"DNS:local.example.test"},
	})
	require.NoError(t, err)
	require.NotEmpty(t, issued.CertificatePEM)
	require.NotEmpty(t, issued.SerialNumber)

	revoked, err := client.RevokeCertificate(ctx, &transport.RevokeCertificateRequest{SerialNumber: issued.SerialNumber})
	require.NoError(t, err)
	assert.True(t, revoked.Success)

	crl, err := client.GenerateCRL(ctx, &transport.GenerateCRLRequest{})
	require.NoError(t, err)
	assert.Contains(t, string(crl.CRLPEM), "X509 CRL")
}

func TestCALocal_RootPersistsAcrossOpens(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	first, closeFirst, err := openLocalCA(ctx, dir)
	require.NoError(t, err)
	before, err := first.GetCACertificate(ctx, &transport.GetCACertificateRequest{})
	require.NoError(t, err)
	require.NoError(t, closeFirst())

	second, closeSecond, err := openLocalCA(ctx, dir)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, closeSecond()) })
	after, err := second.GetCACertificate(ctx, &transport.GetCACertificateRequest{})
	require.NoError(t, err)

	assert.Equal(t, before.SerialNumber, after.SerialNumber, "a reopen loads the same root")
	assert.Equal(t, before.Subject, after.Subject)
}

func TestCALocal_NoFlagStaysRemote(t *testing.T) {
	flag := caCmd.PersistentFlags().Lookup("local")
	require.NotNil(t, flag, "ca carries a persistent --local flag")
	assert.Equal(t, "false", flag.DefValue)

	cmd := &cobra.Command{Use: "probe"}
	cmd.Flags().Bool("local", false, "")
	assert.False(t, caLocalMode(cmd), "without --local the CA commands use the server")

	require.NoError(t, cmd.Flags().Set("local", "true"))
	assert.True(t, caLocalMode(cmd))
}
