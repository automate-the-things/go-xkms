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

//go:build tpm_simulator

package embeddednode

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/preseal"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// TestCloudNodeSealSource_ReadsTheTPMSealedCredential proves the preseal
// source over a real pre-barrier store: refused while the store holds no
// credential, and then the credential sealed there, read anew by each call.
func TestCloudNodeSealSource_ReadsTheTPMSealedCredential(t *testing.T) {
	ctx := context.Background()
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	cfg.Backends.TPM2 = &config.TPM2Config{UseSimulator: true}
	source, err := cloudNodeSealSource(seal.StrategyAWSKMS, cloudidentity.ProviderAWS, "preseal", ownPresealRead(cfg, testLogger()))
	require.NoError(t, err)

	_, err = source.Credential(ctx, "")
	var notFound *preseal.NotFoundError
	require.ErrorAs(t, err, &notFound)

	store, closeStore, err := OpenPreseal(cfg, testLogger())
	require.NoError(t, err)
	require.NoError(t, store.Put(ctx, "platform/awskms-credential",
		[]byte(`{"access_key_id":"sealed-key","secret_access_key":"sealed-secret"}`)))
	require.NoError(t, closeStore())

	for range 2 {
		cred, err := source.Credential(ctx, "")
		require.NoError(t, err)
		require.Equal(t, "sealed-key", cred.KeyID)
		require.Equal(t, "sealed-secret", string(cred.Secret))
		cred.Zero()
	}
}
