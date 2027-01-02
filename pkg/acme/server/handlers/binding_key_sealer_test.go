package handlers

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/dektest"
)

var (
	testKeyringMu sync.Mutex
	testKeyring   *dektest.Keyring
)

// withTestBindingKeys returns the option every test store that holds external
// account bindings is built with: their MAC keys are encrypted under one
// keyring the package's tests share.
func withTestBindingKeys(t testing.TB) objstore.Option {
	t.Helper()
	testKeyringMu.Lock()
	defer testKeyringMu.Unlock()
	if testKeyring == nil {
		testKeyring = dektest.New(t)
	}
	sealer, err := objstore.NewKeyringKeySealer(testKeyring, dektest.ServiceContext)
	require.NoError(t, err)
	return objstore.WithBindingKeySealer(sealer)
}
