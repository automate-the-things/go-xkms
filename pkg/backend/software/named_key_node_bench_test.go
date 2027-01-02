// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package software_test

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"log/slog"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	qrdbstorage "github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// nodeKeyTarget is the common name of the key the node benchmarks address.
const nodeKeyTarget = "bench-target"

// nodeKeyAttrs returns the attributes of key i of a store of mixed types:
// ECDSA, Ed25519, AES and ML-DSA in turn.
func nodeKeyAttrs(cn string, i int) *types.KeyAttributes {
	attrs := &types.KeyAttributes{CN: cn, KeyType: backend.KEY_TYPE_SIGNING, StoreType: backend.STORE_SW}
	switch i % 4 {
	case 0:
		attrs.KeyAlgorithm = x509.ECDSA
		attrs.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P256()}
	case 1:
		attrs.KeyAlgorithm = x509.Ed25519
	case 2:
		attrs.KeyType = backend.KEY_TYPE_SECRET
		attrs.SymmetricAlgorithm = types.SymmetricAES256GCM
	default:
		attrs.QuantumAttributes = &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA44}
	}
	return attrs
}

// newNodeKeyStore returns a software backend over the storage the server
// gives it: a prefix of the embedded node's file engine, behind the node's
// passphrase barrier, with every call run as the node's service principal.
// The store holds keys keys, the target among them, and others records that
// are no keys, beside those the node writes for itself.
func newNodeKeyStore(b *testing.B, keys, others int) *software.SoftwareBackend {
	b.Helper()
	ctx := context.Background()
	node, _, err := embeddednode.OpenEmbeddedNode(ctx, embeddednode.EmbeddedNodeOptions{
		Config: &config.Config{
			Datastore: config.DatastoreConfig{Engine: "file", Path: b.TempDir()},
			Barrier:   config.BarrierConfig{Enabled: true, Strategy: "passphrase"},
		},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		b.Fatalf("OpenEmbeddedNode: %v", err)
	}
	b.Cleanup(func() {
		if err := node.Close(); err != nil {
			b.Errorf("node.Close: %v", err)
		}
	})
	creds, err := seal.CredentialsFor(ctx, []byte("benchmark passphrase"))
	if err != nil {
		b.Fatalf("CredentialsFor: %v", err)
	}
	if err := node.Unseal(ctx, creds); err != nil {
		b.Fatalf("Unseal: %v", err)
	}
	store := qrdbstorage.NewBackend(node.Client().KV(), qrdbstorage.WithCallContext(
		func(ctx context.Context) (context.Context, error) {
			return node.ServiceContext(qrdbsdk.ContextWithTenant(ctx, qrdbsdk.SystemTenantID))
		}))
	for i := range others {
		if err := store.Put(ctx, fmt.Sprintf("others/%d", i), make([]byte, 512)); err != nil {
			b.Fatalf("Put: %v", err)
		}
	}
	view, err := storage.NewPrefixBackend(store, "software/")
	if err != nil {
		b.Fatalf("NewPrefixBackend: %v", err)
	}
	created, err := software.NewBackend(&software.Config{KeyStorage: view})
	if err != nil {
		b.Fatalf("NewBackend: %v", err)
	}
	be := created.(*software.SoftwareBackend)
	for i := range keys {
		cn := fmt.Sprintf("bench-%d", i)
		if i == 0 {
			cn = nodeKeyTarget
		}
		attrs := nodeKeyAttrs(cn, i)
		if attrs.IsSymmetric() {
			_, err = be.GenerateSymmetricKey(ctx, attrs)
		} else {
			_, err = be.GenerateKey(ctx, attrs)
		}
		if err != nil {
			b.Fatalf("create key %d: %v", i, err)
		}
	}
	return be
}

func listNodeKeys(ctx context.Context, be *software.SoftwareBackend) error {
	_, err := be.ListKeys(ctx)
	return err
}

// signNodeKey resolves the target through the listing, as the service does,
// and signs with it.
func signNodeKey(ctx context.Context, be *software.SoftwareBackend) error {
	keys, err := be.ListKeys(ctx)
	if err != nil {
		return err
	}
	for _, attrs := range keys {
		if attrs.CN != nodeKeyTarget {
			continue
		}
		signer, err := be.Signer(ctx, attrs)
		if err != nil {
			return err
		}
		digest := sha256.Sum256([]byte(nodeKeyTarget))
		_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		return err
	}
	return backend.ErrKeyNotFound
}

// BenchmarkNamedKeyNode measures the listing and the signature with one named
// key over the embedded node's storage, against the number of keys and of
// other records in it. Each caller runs b.N operations, so ns/op is the time
// one caller waits for one operation.
//
//	go test -run '^$' -bench NamedKeyNode ./pkg/backend/software
func BenchmarkNamedKeyNode(b *testing.B) {
	for _, size := range []struct{ keys, others int }{{100, 0}, {1000, 0}, {100, 3000}} {
		b.Run(fmt.Sprintf("keys=%d/others=%d", size.keys, size.others), func(b *testing.B) {
			be := newNodeKeyStore(b, size.keys, size.others)
			for _, op := range []struct {
				name string
				run  func(context.Context, *software.SoftwareBackend) error
			}{{"list", listNodeKeys}, {"sign", signNodeKey}} {
				for _, callers := range []int{1, 8} {
					b.Run(fmt.Sprintf("%s/callers=%d", op.name, callers), func(b *testing.B) {
						ctx := context.Background()
						var wg sync.WaitGroup
						for range callers {
							wg.Go(func() {
								for range b.N {
									if err := op.run(ctx, be); err != nil {
										b.Error(err)
										return
									}
								}
							})
						}
						wg.Wait()
					})
				}
			}
		})
	}
}
