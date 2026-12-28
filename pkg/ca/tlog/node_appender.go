package tlog

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/jeremyhahn/go-qrdb/pkg/vlog"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
)

// VlogSource is a qrdb client exposing the node's verifiable logs
// (*qrdbsdk.Client).
type VlogSource interface {
	Vlog() transport.VlogClient
}

// KeyTypeSource names the head-signature type of the key that signs the
// logs' checkpoints (*HeadSignerProvider).
type KeyTypeSource interface {
	KeyType(ctx context.Context) (qrdbsdk.HeadSignatureType, error)
}

// NodeAppenderConfig configures a NodeAppender.
type NodeAppenderConfig struct {
	// Tenant prefixes each log's checkpoint origin: "<Tenant>/<log>".
	Tenant string
	// Keys gives the signature type a log is created with.
	Keys KeyTypeSource
	// Context, when set, derives the context every node call runs in
	// (tenant and caller identity the node's log service authorizes).
	Context func(context.Context) (context.Context, error)
	// CreateContext, when set, derives the context a missing log is created
	// in, for a caller that may append and may not create a log. Unset, the
	// log is created in the append's own context.
	CreateContext func(context.Context) (context.Context, error)
}

// NodeAppender appends entries to the node's verifiable logs, creating a
// log, signed by the CA key, on first use.
type NodeAppender struct {
	client VlogSource
	cfg    NodeAppenderConfig
	mu     sync.Mutex
}

// LogExistsError is returned when a create names a log that already exists.
type LogExistsError = vlog.LogExistsError

// LogNotFoundError is returned when an append names a log that does not exist.
type LogNotFoundError = vlog.LogNotFoundError

// The node's refusals of a read: an entry index past the tree, a tree size
// past the log or out of order, and a name that addresses no single log.
type (
	IndexOutOfRangeError = vlog.IndexOutOfRangeError
	SizeOutOfRangeError  = vlog.SizeOutOfRangeError
	InvalidLogNameError  = vlog.InvalidLogNameError
)

// VerifyHead checks a signed log head's signature over origin's checkpoint with a public key.
var VerifyHead = vlog.VerifyHead

// NewNodeAppender returns an Appender over client.
func NewNodeAppender(client VlogSource, cfg NodeAppenderConfig) *NodeAppender {
	return &NodeAppender{client: client, cfg: cfg}
}

// Append appends one entry to log, creating the log when the node reports
// it missing.
//
// When Keys reports a key that cannot sign a log checkpoint
// (*UnsupportedKeyError: go-qrdb's verifiable log signs heads with Ed25519
// and ECDSA P-256 only), Append appends nothing and returns nil: the CA's
// log is off for that key and the CA goes on issuing. Every other key error
// takes the normal path, so an unbound CA still fails the append. A caller
// that must not go on unlogged appends through Required.
func (a *NodeAppender) Append(ctx context.Context, log string, entry []byte) error {
	if a.unsupportedKey(ctx) != nil {
		return nil
	}
	_, err := a.append(ctx, log, entry)
	return err
}

// AppendIndexed appends one entry to log, creating the log when the node
// reports it missing, and returns the entry's index in the log. It never
// skips the append: a CA key that cannot sign the log's checkpoint fails it
// with the *UnsupportedKeyError.
func (a *NodeAppender) AppendIndexed(ctx context.Context, log string, entry []byte) (uint64, error) {
	if err := a.unsupportedKey(ctx); err != nil {
		return 0, err
	}
	return a.append(ctx, log, entry)
}

// append appends one entry to log, creating the log when it is missing, and
// returns the entry's index.
func (a *NodeAppender) append(ctx context.Context, log string, entry []byte) (uint64, error) {
	if a.cfg.Context != nil {
		c, err := a.cfg.Context(ctx)
		if err != nil {
			return 0, err
		}
		ctx = c
	}
	vl := a.client.Vlog()
	req := &vlogwire.AppendRequest{Log: log, Entries: [][]byte{entry}}
	res, err := vl.VlogAppend(ctx, req)
	var nf *vlog.LogNotFoundError
	if errors.As(err, &nf) {
		if err := a.create(ctx, vl, log); err != nil {
			return 0, err
		}
		res, err = vl.VlogAppend(ctx, req)
	}
	if err != nil {
		return 0, err
	}
	if res == nil || res.Count != 1 {
		return 0, fmt.Errorf("tlog: append to %s not confirmed", log)
	}
	return res.FirstIndex, nil
}

func (a *NodeAppender) create(ctx context.Context, vl transport.VlogClient, log string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.Keys == nil {
		return &CAUnboundError{}
	}
	typ, err := a.cfg.Keys.KeyType(ctx)
	if err != nil {
		return err
	}
	if a.cfg.CreateContext != nil {
		if ctx, err = a.cfg.CreateContext(ctx); err != nil {
			return err
		}
	}
	_, err = vl.VlogCreate(ctx, &vlogwire.CreateRequest{
		Log: log, Origin: a.cfg.Tenant + "/" + log, SigningKeyType: typ,
	})
	var exists *vlog.LogExistsError
	if errors.As(err, &exists) {
		return nil
	}
	return err
}

// unsupportedKey returns the *UnsupportedKeyError of a key no log checkpoint
// can be signed with, and nil for any other answer of Keys.
func (a *NodeAppender) unsupportedKey(ctx context.Context) error {
	if a.cfg.Keys == nil {
		return nil
	}
	if _, err := a.cfg.Keys.KeyType(ctx); IsUnsupportedKey(err) {
		return err
	}
	return nil
}

// requiredNode is a NodeAppender that fails where Append skips.
type requiredNode struct{ node *NodeAppender }

// Append appends one entry to log, or returns the *UnsupportedKeyError of a
// CA key that cannot sign the log's checkpoint.
func (r requiredNode) Append(ctx context.Context, log string, entry []byte) error {
	_, err := r.node.AppendIndexed(ctx, log, entry)
	return err
}

// Required returns a for a caller that must not hand anything out unlogged.
// A NodeAppender skips the append, and reports success, while the CA key
// cannot sign a log checkpoint; the appender Required returns for it fails
// with the *UnsupportedKeyError instead. Any other appender is returned
// unchanged.
func Required(a Appender) Appender {
	if n, ok := a.(*NodeAppender); ok {
		return requiredNode{node: n}
	}
	return a
}

// IsUnsupportedKey reports whether err says the CA key cannot sign a log
// checkpoint.
func IsUnsupportedKey(err error) bool {
	var unsupported *UnsupportedKeyError
	return errors.As(err, &unsupported)
}
