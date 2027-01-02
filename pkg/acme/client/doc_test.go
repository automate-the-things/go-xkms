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

package client_test

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"go/parser"
	"go/token"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestQuickStart_IsTheCompiledExample proves the package documentation prints
// serveACME as it is compiled here, with its imports.
func TestQuickStart_IsTheCompiledExample(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "doc.go", nil, parser.ParseComments|parser.PackageClauseOnly)
	require.NoError(t, err)
	_, printed, found := strings.Cut(file.Doc.Text(), "\n\timport (\n")
	require.True(t, found, "the quick start has no imports")
	printed, _, found = strings.Cut(printed, "\n# ")
	require.True(t, found, "the quick start has no end")

	source, err := os.ReadFile("quickstart_test.go")
	require.NoError(t, err)
	_, compiled, found := strings.Cut(string(source), "\nimport (\n")
	require.True(t, found, "the compiled example has no imports")

	printed = strings.ReplaceAll(printed, "\n\t", "\n")
	assert.Equal(t, strings.TrimSpace(compiled), strings.TrimSpace(printed))
}

// keyRecorder keeps the password of the listener key the quick start creates.
type keyRecorder struct {
	xkms.Backend
	password types.Password
}

func (r *keyRecorder) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs.KeyType == types.KeyTypeTLS {
		r.password = attrs.Password
	}
	return r.Backend.GenerateECDSA(ctx, attrs)
}

// TestQuickStart_ProtectsTheListenerKey runs the quick start and proves the
// listener key it creates opens with the software keystore password the CA is
// configured with and with no other, and that its copy of the password is
// cleared.
func TestQuickStart_ProtectsTheListenerKey(t *testing.T) {
	t.Parallel()
	const host, configured = "acme.example.com", "listener-key-s3cret"
	keys, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: keys, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	keystore := &keyRecorder{Backend: backend}
	certs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	sealed, err := types.NewLiteralSecretValue(context.Background(), []byte(configured))
	require.NoError(t, err)

	caConfig := ca.DefaultMultiIdentityCAConfig()
	caConfig.Identity[0].Subject.CommonName = "Quick Start Test CA"
	caConfig.Identity[0].Keys[0].KeyType = "CA"
	caConfig.Identity[0].Keystores = &ca.CAKeystoresConfig{Software: &ca.CAKeystoreSoftwareConfig{Password: sealed}}
	params := &ca.MultiIdentityParams{
		Config:   caConfig,
		KeyStore: keystore,
		BackendForStore: func(string, types.StoreType) (xkms.Backend, error) {
			return keystore, nil
		},
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        certs,
		Profiles:         ca.NewDefaultProfileRegistry(),
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	config := client.DefaultTrustedCAConfig()
	config.DataDir = t.TempDir()
	config.ACME.ExternalURL = "https://" + host
	config.ACME.CAIdentifiers = []string{host}
	config.ACME.HTTPSAddr = free.Addr().String()
	require.NoError(t, free.Close())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan struct{})
	var serveErr error
	go func() {
		defer close(ended)
		serveErr = serveACME(ctx, params, testutil.NewMemoryDAOFactory(), config)
	}()
	// A handshake needs the key Serve opened. The first one shows the test
	// the certificate of the listener, and the next one trusts it.
	roots := x509.NewCertPool()
	served := false
	require.Eventually(t, func() bool {
		select {
		case <-ended:
			return true
		default:
		}
		conn, err := tls.Dial("tcp", config.ACME.HTTPSAddr, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13})
		if err != nil {
			var untrusted *tls.CertificateVerificationError
			if errors.As(err, &untrusted) {
				roots.AddCert(untrusted.UnverifiedCertificates[0])
			}
			return false
		}
		served = true
		return conn.Close() == nil
	}, time.Minute, 10*time.Millisecond, "the quick start serves no handshake")
	cancel()
	<-ended
	require.NoError(t, serveErr)
	require.True(t, served, "the quick start ended before a handshake")

	require.NotNil(t, keystore.password, "the listener key is created without a password")
	assert.Nil(t, keystore.password.Bytes(), "the copy of the password is not cleared")
	open := func(password types.Password) error {
		_, err := keystore.GetKey(context.Background(), &types.KeyAttributes{
			CN: host, KeyType: types.KeyTypeTLS, StoreType: types.StoreSoftware,
			KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}, Password: password,
		})
		return err
	}
	right, err := types.NewPasswordFromString(configured)
	require.NoError(t, err)
	wrong, err := types.NewPasswordFromString("another-s3cret")
	require.NoError(t, err)
	assert.NoError(t, open(right))
	assert.ErrorContains(t, open(wrong), "incorrect password")
	assert.Error(t, open(nil), "the listener key opens without a password")
}
