package xkms

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeyQuota_ImportKeyRefusedIsTypedAndCreatesNoKey(t *testing.T) {
	svc, q := keyQuotaService(t, 1)
	const wrapAlg = string(backend.WrappingAlgorithmRSAES_OAEP_SHA_256)

	first := make([]byte, 32)
	_, err := rand.Read(first)
	require.NoError(t, err)
	require.NoError(t, runImportCeremony(t, svc, "", "quota-import-ok", "aes", 256, "", wrapAlg, first))
	assert.Equal(t, int64(1), q.usage(""))

	second := make([]byte, 32)
	_, err = rand.Read(second)
	require.NoError(t, err)
	err = runImportCeremony(t, svc, "", "quota-import-refused", "aes", 256, "", wrapAlg, second)
	require.Error(t, err)
	var qerr *ErrKeyQuota
	require.ErrorAs(t, err, &qerr)
	assert.ErrorIs(t, err, errFakeKeyQuotaFull)
	assert.Equal(t, int64(1), q.usage(""))
	assert.Equal(t, 1, q.reserves)

	_, err = svc.GetKeyMetadata(context.Background(), keyRequest("quota-import-refused"))
	assert.Error(t, err, "a refused import must not create the key")
}
