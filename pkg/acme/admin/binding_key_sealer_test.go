package admin

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/dektest"
)

var (
	testKeyringMu sync.Mutex
	testKeyring   *dektest.Keyring
)

// withTestBindingKeys returns the option every test store that holds external
// account bindings is built with: their MAC keys are encrypted under one
// keyring the package's tests share.
func withTestBindingKeys(t testing.TB) acmeobjstore.Option {
	t.Helper()
	testKeyringMu.Lock()
	defer testKeyringMu.Unlock()
	if testKeyring == nil {
		testKeyring = dektest.New(t)
	}
	sealer, err := acmeobjstore.NewKeyringKeySealer(testKeyring, dektest.ServiceContext)
	require.NoError(t, err)
	return acmeobjstore.WithBindingKeySealer(sealer)
}
