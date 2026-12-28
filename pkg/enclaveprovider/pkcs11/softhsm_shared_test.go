//go:build softhsm && pkcs11

package pkcs11

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	backendpkcs11 "github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
)

// TestModule_SharedWithTheBackend_OnSoftHSM: the loader and the PKCS#11
// backend have one module open. Whichever opened it first closes first, and
// the other still calls the module.
func TestModule_SharedWithTheBackend_OnSoftHSM(t *testing.T) {
	provision := func(t *testing.T) (softhsmtest.Token, *backendpkcs11.Backend) {
		token := softhsmtest.Provision(t, "shared")
		b, err := backendpkcs11.NewBackend(&backendpkcs11.Config{
			Library:     token.Library,
			TokenLabel:  token.Label,
			PIN:         secrettest.Literal(t, []byte(token.UserPIN)),
			KeyStorage:  storage.New(),
			CertStorage: storage.New(),
		})
		require.NoError(t, err)
		return token, b
	}

	t.Run("the loader first", func(t *testing.T) {
		token, b := provision(t)
		m := open(t, token.Library)
		require.NoError(t, b.Login())

		require.NoError(t, m.close())
		random, err := b.GenerateRandom(8)
		require.NoError(t, err, "the loader finalized the backend's module")
		require.Len(t, random, 8)

		require.NoError(t, b.Close())
		require.Equal(t, ckrCryptokiNotInitialized, m.lib.call(fnFinalize, 0), "the last user left the module initialized")
	})

	t.Run("the backend first", func(t *testing.T) {
		token, b := provision(t)
		require.NoError(t, b.Login())
		m := open(t, token.Library)
		require.False(t, m.hold.Foreign())

		require.NoError(t, b.Close())
		// freeSlot asks the module for its slots and their tokens, and fails if
		// the backend finalized it.
		(&softToken{path: token.Library, module: m}).freeSlot(t)

		require.NoError(t, m.close())
		require.Equal(t, ckrCryptokiNotInitialized, m.lib.call(fnFinalize, 0), "the last user left the module initialized")
	})
}
