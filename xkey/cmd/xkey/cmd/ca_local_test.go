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
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

func TestCALocal_IssueRevokeCRLRoundTrip(t *testing.T) {
	ctx := context.Background()
	initLocalCABarrier(t)
	client, err := connectLocalCA(newLocalCACmd(t))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })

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

// initLocalCABarrier gives the test an isolated xkey home with an
// initialised barrier and its password in the environment.
func initLocalCABarrier(t *testing.T) string {
	t.Helper()
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	const password = "correct-horse-battery-staple"
	dataDir := initTestOATHBarrier(t, home, password)
	t.Setenv("XKEY_BARRIER_PASSWORD", password)
	return dataDir
}

func TestCALocal_RootPersistsAcrossOpens(t *testing.T) {
	ctx := context.Background()
	initLocalCABarrier(t)

	first, err := connectLocalCA(newLocalCACmd(t))
	require.NoError(t, err)
	before, err := first.GetCACertificate(ctx, &transport.GetCACertificateRequest{})
	require.NoError(t, err)
	require.NoError(t, first.Close())

	second, err := connectLocalCA(newLocalCACmd(t))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, second.Close()) })
	after, err := second.GetCACertificate(ctx, &transport.GetCACertificateRequest{})
	require.NoError(t, err)

	assert.Equal(t, before.SerialNumber, after.SerialNumber, "a reopen loads the same root")
	assert.Equal(t, before.Subject, after.Subject)
}

func TestCALocal_NoFlagStaysRemote(t *testing.T) {
	flag := caCmd.PersistentFlags().Lookup("local")
	require.NotNil(t, flag, "ca carries a persistent --local flag")
	assert.Equal(t, "false", flag.DefValue)

	isolateXKMSdEndpoint(t)
	cmd := &cobra.Command{Use: "probe"}
	cmd.Flags().Bool("local", false, "")
	assert.False(t, caLocalMode(cmd), "without --local the CA commands use the server")

	// Without --local and with no server configured, getSDKClient and a
	// subcommand both fail on the missing server URL.
	client, err := getSDKClient(cmd)
	if client != nil {
		assert.NoError(t, client.Close())
	}
	require.ErrorIs(t, err, ErrXKMSdURLRequired)
	err = runCAInfo(cmd, nil)
	require.ErrorIs(t, err, ErrXKMSdURLRequired)

	require.NoError(t, cmd.Flags().Set("local", "true"))
	assert.True(t, caLocalMode(cmd))
}

// newLocalCACmd returns a detached command with --local set and the barrier
// password flags, the way `xkey ca --local` reaches connectLocalCA.
func newLocalCACmd(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "probe"}
	cmd.Flags().Bool("local", true, "")
	addBarrierPasswordFlags(cmd)
	cmd.SetContext(t.Context())
	return cmd
}

// parsesAsPrivateKey reports whether raw, as DER or PEM, is a private key.
func parsesAsPrivateKey(raw []byte) bool {
	ders := [][]byte{raw}
	if block, _ := pem.Decode(raw); block != nil {
		ders = append(ders, block.Bytes)
	}
	for _, der := range ders {
		if _, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			return true
		}
		if _, err := x509.ParseECPrivateKey(der); err == nil {
			return true
		}
		if _, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			return true
		}
	}
	return false
}

// assertNoPlainCAKeys fails when a record under ca/keys/ in engine parses as
// a private key, closes engine, and returns how many records it read.
func assertNoPlainCAKeys(t *testing.T, engine xkms.StorageBackend) int {
	t.Helper()
	defer func() { require.NoError(t, engine.Close()) }()
	keys, err := engine.List(t.Context(), "ca/keys/")
	require.NoError(t, err)
	for _, key := range keys {
		raw, err := engine.Get(t.Context(), key)
		require.NoError(t, err)
		assert.False(t, parsesAsPrivateKey(raw), "record %s holds a plaintext private key", key)
	}
	return len(keys)
}

func TestCALocal_RootKeyNotPlaintextOnDisk(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	const password = "correct-horse-battery-staple"
	dataDir := initTestOATHBarrier(t, home, password)
	t.Setenv("XKEY_BARRIER_PASSWORD", password)

	client, err := connectLocalCA(newLocalCACmd(t))
	require.NoError(t, err)
	_, err = client.GetCACertificate(t.Context(), &transport.GetCACertificateRequest{})
	require.NoError(t, err)
	require.NoError(t, client.Close())

	// The barrier's backing engine holds the root key, and only as ciphertext.
	barrierEngine, err := xkms.NewFileStorageBackend(dataDir)
	require.NoError(t, err)
	assert.Positive(t, assertNoPlainCAKeys(t, barrierEngine), "the local CA root key lives in the barrier store")

	// No plain engine in the CA feature directory holds a key either.
	caDir, err := featureDataDir("ca")
	require.NoError(t, err)
	plain, err := openEngineStore(caDir)
	require.NoError(t, err)
	assertNoPlainCAKeys(t, plain)
}

func TestCALocal_RefusesWhileBarrierSealed(t *testing.T) {
	home := isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	initTestOATHBarrier(t, home, "correct-password")

	for name, password := range map[string]string{"no password": "", "wrong password": "wrong-password"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XKEY_BARRIER_PASSWORD", password)
			client, err := connectLocalCA(newLocalCACmd(t))
			if client != nil {
				assert.NoError(t, client.Close())
			}
			require.Error(t, err, "local mode must refuse while the barrier is sealed")
			assert.ErrorIs(t, err, ErrCALocalOpenFailed)
			assert.ErrorIs(t, err, ErrBarrierStoreOpenFailed)
		})
	}
}

func TestCALocal_RefusesWithoutBarrier(t *testing.T) {
	isolatedBackupHome(t)
	t.Chdir(t.TempDir())
	t.Setenv("XKEY_BARRIER_PASSWORD", "")

	client, err := connectLocalCA(newLocalCACmd(t))
	if client != nil {
		assert.NoError(t, client.Close())
	}
	require.Error(t, err, "with no barrier there is nowhere to keep the root key sealed")
	assert.ErrorIs(t, err, ErrCALocalOpenFailed)
}
