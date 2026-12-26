package admin

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
)

var (
	testBarriersMu sync.Mutex
	testBarriers   *seal.BarrierRegistry
)

// withTestBindingKeys returns the option every test store that holds external
// account bindings is built with: their MAC keys are sealed on one barrier
// registry the package's tests share.
func withTestBindingKeys(t testing.TB) acmeobjstore.Option {
	t.Helper()
	testBarriersMu.Lock()
	defer testBarriersMu.Unlock()
	if testBarriers == nil {
		testBarriers = barriertest.NewRegistry(t)
	}
	sealer, err := acmeobjstore.NewBarrierKeySealer(testBarriers)
	require.NoError(t, err)
	return acmeobjstore.WithBindingKeySealer(sealer)
}
