// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build pkcs11

package pkcs11

import (
	"context"
	"fmt"

	"github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/internal/boundkey"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// signerKeyID returns the CKA_ID of the key pair Signer opens for attrs: the
// one resolveKeyID derives, or, when ctx asks for the exact listed object
// (boundkey.WithExact), the one ListKeys read it with. Caller must hold b.mu.
func (b *Backend) signerKeyID(ctx context.Context, attrs *types.KeyAttributes) ([]byte, error) {
	if !boundkey.Exact(ctx) {
		return b.resolveKeyID(attrs)
	}
	id, ok := boundkey.Identity(attrs)
	if !ok {
		return nil, &errs.Detail{Err: ErrInvalidKeyAttributes, Detail: fmt.Sprintf("the listing gives no CKA_ID for key %s", attrs.CN)}
	}
	if err := b.checkOneKeyPair(id, attrs.CN); err != nil {
		return nil, err
	}
	return id, nil
}

// checkOneKeyPair refuses id unless it names one private key and one public
// key on the token. PKCS#11 does not keep a CKA_ID unique, and a search by a
// shared one returns any of its objects.
func (b *Backend) checkOneKeyPair(id []byte, cn string) error {
	return b.pool.WithSession(func(session pkcs11.SessionHandle) error {
		for _, half := range []struct {
			kind  string
			class uint
		}{
			{"private", pkcs11.CKO_PRIVATE_KEY},
			{"public", pkcs11.CKO_PUBLIC_KEY},
		} {
			objects, err := b.findObjectsByClassAndID(session, half.class, id)
			if err != nil {
				return &errs.Wrapped{Msg: "find the listed key " + cn, Err: err}
			}
			switch {
			case len(objects) == 0:
				return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: cn}
			case len(objects) > 1:
				return &errs.Detail{Err: ErrInvalidKeyAttributes, Detail: fmt.Sprintf("%d %s keys on the token have the CKA_ID of key %s", len(objects), half.kind, cn)}
			}
		}
		return nil
	})
}
