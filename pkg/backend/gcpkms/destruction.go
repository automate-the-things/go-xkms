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

//go:build gcpkms

package gcpkms

import (
	"context"
	"errors"
	"strings"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var _ types.KeyDestructionReporter = (*Backend)(nil)

// KeyDestructionID returns the resource name of the crypto key attrs names. It
// covers every version of the key, and Cloud KMS shows the key also when all
// its versions are scheduled for destruction or destroyed.
func (b *Backend) KeyDestructionID(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	if attrs == nil || attrs.CN == "" {
		return "", ErrInvalidKeyAttributes
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	name := b.cryptoKeyName(attrs.CN)
	if _, err := b.keyVersions(ctx, name); err != nil {
		return "", err
	}
	return name, nil
}

// KeyDestroyed reports whether the crypto key with the resource name id is
// gone, or has no version left that holds or may hold key material. A version
// in DESTROY_SCHEDULED can be restored, so it is not destroyed.
func (b *Backend) KeyDestroyed(ctx context.Context, id string) (bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	// Another key ring may not have a key of that name, which says nothing
	// of the key asked for.
	if name, ok := strings.CutPrefix(id, b.cryptoKeyName("")); !ok || name == "" || strings.Contains(name, "/") {
		return false, &errs.Detail{Err: ErrInvalidKeyAttributes, Detail: id + " is not a crypto key in " + b.config.KeyRingName()}
	}
	versions, err := b.keyVersions(ctx, id)
	if errors.Is(err, backend.ErrKeyNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	for _, version := range versions {
		if version.GetState() != kmspb.CryptoKeyVersion_DESTROYED {
			return false, nil
		}
	}
	return true, nil
}

// keyVersions returns the versions of the crypto key name, of which there is
// at least one. The error matches backend.ErrKeyNotFound when Cloud KMS
// answers that there is no such key. The caller holds b.mu.
func (b *Backend) keyVersions(ctx context.Context, name string) ([]*kmspb.CryptoKeyVersion, error) {
	if b.client == nil {
		return nil, ErrNotInitialized
	}
	versions, err := b.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{Parent: name})
	if status.Code(err) == codes.NotFound {
		return nil, &errs.Joined{Lead: backend.ErrKeyNotFound, Detail: name, Cause: err}
	}
	if err != nil {
		return nil, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: "list the versions of " + name, Cause: err}
	}
	if len(versions) == 0 {
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: name + " is shown without a version"}
	}
	return versions, nil
}
