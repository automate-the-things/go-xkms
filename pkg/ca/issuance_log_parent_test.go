package ca

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// embeddingParentCA wraps a *CA by embedding it, as a decorator does.
type embeddingParentCA struct {
	*CA
}

// opaqueParentCA wraps a parent behind the TrustedCA interface only, so the
// policy of the CA it holds cannot be seen.
type opaqueParentCA struct {
	TrustedCA
}

// newIssuanceLogParent builds and initialises a root that logs to log, and
// returns the parameters its intermediate is built from: the child takes the
// unlogged opt-out so that only the parent's policy can log its certificate.
func newIssuanceLogParent(t *testing.T, log IssuanceLog) (TrustedCA, *Params) {
	t.Helper()
	params := &Params{
		Identity: []Identity{
			rootIdentity("Wrapped Parent"),
			intermediateIdentity("Wrapped Child", "Wrapped Parent"),
		},
		KeyStore:        newInMemoryBackend(t),
		BackendForStore: singleBackendFactory(newInMemoryBackend(t)),
		RevocationStore: storage.NewMemory(),
		IssuanceLog:     log,
		CertStore:       newInMemoryCertStore(t),
	}
	root, err := NewParentCA(params)
	require.NoError(t, err)
	require.NoError(t, root.Init(context.Background()))

	childParams := *params
	childParams.IssuanceLog = nil
	childParams.UnloggedIssuance = true
	return root, &childParams
}

// A parent that embeds a *CA passes its policy through: the intermediate is
// built and its entry goes to the wrapped CA's log.
func TestIssuanceLog_IntermediateEmbeddingParent(t *testing.T) {
	parentLog := &recordingIssuanceLog{}
	root, childParams := newIssuanceLogParent(t, parentLog)

	child, err := NewIntermediateCA(context.Background(), childParams, embeddingParentCA{CA: root.(*CA)})
	require.NoError(t, err)

	cert := child.(*CA).intermediateCert
	require.NotNil(t, cert)
	assert.True(t, parentLog.loggedSerial(cert), "the intermediate's entry must be in the wrapped parent's log")
}

// A parent wrapped behind the interface alone exposes no policy, so the
// intermediate is refused with an error that names that, not a missing log:
// the parent may well have one.
func TestIssuanceLog_IntermediateOpaqueParentRefused(t *testing.T) {
	parentLog := &recordingIssuanceLog{}
	root, childParams := newIssuanceLogParent(t, parentLog)
	before := len(parentLog.entries)

	child, err := NewIntermediateCA(context.Background(), childParams, opaqueParentCA{TrustedCA: root})
	require.ErrorIs(t, err, ErrParentIssuancePolicy)
	assert.NotErrorIs(t, err, ErrIssuanceLogRequired)
	assert.Nil(t, child)
	assert.Len(t, parentLog.entries, before, "nothing is signed for a refused intermediate")
}
