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

package compose

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
)

// TestBuildCA_OfflineRootWaitsIsNotAFailedStart (go-xkms#3061): a CA under
// an offline root that waits for its signed children starts, on the first
// start and on a restart, and refuses issuance until they are imported.
func TestBuildCA_OfflineRootWaitsIsNotAFailedStart(t *testing.T) {
	const rootCN = "Compose Offline Root"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: rootCN},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	cfg := ca.DefaultMultiIdentityCAConfigWithIntermediate()
	cfg.Identity[0].Subject = ca.Subject{CommonName: rootCN}
	cfg.Identity[0].Keys = nil
	cfg.Identity[0].CertificateFile = file
	params := CAParams{
		Config:          cfg,
		DAOs:            testutil.NewMemoryDAOFactory(),
		Storage:         memoryStorage(t),
		BackendForStore: backendForStore(hostdeps.NewService(t)),
	}
	ctx := context.Background()

	for _, start := range []string{"first start", "restart"} {
		built, err := BuildCA(ctx, params)
		require.NoError(t, err, start)
		require.NotNil(t, built, start)
		assert.False(t, built.IsInitialized(), start)
		offline, ok := built.(ca.OfflineRootCA)
		require.True(t, ok, start)
		awaiting, err := offline.AwaitingIssuedCA(ctx)
		require.NoError(t, err, start)
		assert.Len(t, awaiting, 2, start)
		_, err = built.CACertificate()
		assert.ErrorIs(t, err, ca.ErrAwaitingIssuedCA, start)
	}
}
