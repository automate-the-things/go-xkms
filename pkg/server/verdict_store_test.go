package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestComposedStores_NoEngineOpensNoVerdictStore: the daemon configures no
// continuous-attestation engine, so start-up opens no verdict store; a store
// without an engine would hold a database open for an API that only refuses.
func TestComposedStores_NoEngineOpensNoVerdictStore(t *testing.T) {
	s := newQRDBTestServer(t)
	s.ctx = context.Background()
	t.Cleanup(func() { _ = s.closeQRDBStorage() })

	stores := s.composedStores()
	assert.Nil(t, stores.Verdicts, "start-up without an engine opened the verdict store")
}
