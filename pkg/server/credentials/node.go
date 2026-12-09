package credentials

import (
	"context"

	"github.com/jeremyhahn/go-qrdb/pkg/secure"
)

// NodeCredentials is the part of an embedded go-qrdb node's credential
// service (lifecycle.Node.Credential, a service.CredentialServicer) the
// barrier strategy uses.
type NodeCredentials interface {
	CredentialStore(ctx context.Context, name string, value []byte) error
	CredentialRetrieveBuffer(ctx context.Context, name string) (*secure.Buffer, error)
	CredentialSubmit(ctx context.Context, name string, value []byte) error
	CredentialDelete(ctx context.Context, name string) error
	CredentialList(ctx context.Context) ([]string, error)
}

// NewNodeBarrier returns a barrier-strategy Service over the embedded node's
// own credential service.
//
// A credential service built over the node's system barrier (New) does not
// keep its records: the node treats that barrier as a layout source and, at
// its next boot, moves every record under the barrier strategy's prefix into
// its replicated store, where only the node's own service reads them. A
// credential stored that way is gone after a restart. The node's service
// reads and writes the replicated store, so its records survive.
func NewNodeBarrier(node NodeCredentials) (*Service, error) {
	if node == nil {
		return nil, ErrNilBarrier
	}
	return &Service{store: nodeCredentials{node: node}, strategy: StrategyBarrier}, nil
}

// nodeCredentials adapts NodeCredentials to credentialStore.
type nodeCredentials struct {
	node NodeCredentials
}

// StoreCredential stores value under name in the node's credential service.
func (n nodeCredentials) StoreCredential(ctx context.Context, name string, value []byte) error {
	return n.node.CredentialStore(ctx, name, value)
}

// RetrieveCredentialBuffer returns name's value in protected memory.
func (n nodeCredentials) RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error) {
	return n.node.CredentialRetrieveBuffer(ctx, name)
}

// SubmitCredential submits value under name.
func (n nodeCredentials) SubmitCredential(ctx context.Context, name string, value []byte) error {
	return n.node.CredentialSubmit(ctx, name, value)
}

// DeleteCredential removes name and its versions.
func (n nodeCredentials) DeleteCredential(ctx context.Context, name string) error {
	return n.node.CredentialDelete(ctx, name)
}

// ListCredentials returns the stored credential names.
func (n nodeCredentials) ListCredentials(ctx context.Context) ([]string, error) {
	return n.node.CredentialList(ctx)
}
