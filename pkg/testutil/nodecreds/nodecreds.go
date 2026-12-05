// Package nodecreds builds the go-qrdb node's credential service over a test
// barrier, the same service type an embedded node exposes as
// lifecycle.Node.Credential.
package nodecreds

import (
	"log/slog"
	"testing"

	qrdbservice "github.com/jeremyhahn/go-qrdb/pkg/service"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/seal"
)

// FromBarrier returns the node credential service over barrier, or nil when
// barrier is nil.
func FromBarrier(t testing.TB, barrier *seal.Barrier) qrdbservice.CredentialServicer {
	t.Helper()
	if barrier == nil {
		return nil
	}
	store, err := qrdbsdk.NewVersionedCredentialService(
		&qrdbsdk.CredentialConfig{Strategy: qrdbsdk.CredentialStrategyBarrier}, barrier, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("nodecreds: %v", err)
	}
	return qrdbservice.NewCredentialService(store)
}
