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

//go:build awskms

package awskms

import (
	"context"
	"errors"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var _ types.KeyDestructionReporter = (*Backend)(nil)

// KeyDestructionID returns the ARN of the KMS key attrs names. Unlike the bare
// key ID it says in which account and region the key is, and so where a "not
// found" means that the key is gone.
func (b *Backend) KeyDestructionID(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	if err := b.initClient(ctx); err != nil {
		return "", err
	}
	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return "", err
	}
	key, err := b.describeKey(ctx, keyID)
	if err != nil {
		return "", err
	}
	if key == nil {
		return "", &errs.Detail{Err: backend.ErrKeyNotFound, Detail: keyID}
	}
	id := aws.ToString(key.Arn)
	if err := b.checkKeyARN(id); err != nil {
		return "", err
	}
	return id, nil
}

// KeyDestroyed reports whether the KMS key with the ARN id no longer exists.
// KMS has no state for a destroyed key: it shows one as pending deletion until
// the waiting period is over and the key is deleted, and does not find it then.
func (b *Backend) KeyDestroyed(ctx context.Context, id string) (bool, error) {
	if err := b.initClient(ctx); err != nil {
		return false, err
	}
	if err := b.checkKeyARN(id); err != nil {
		return false, err
	}
	key, err := b.describeKey(ctx, id)
	return err == nil && key == nil, err
}

// DeleteKeyByID schedules the deletion of the KMS key with the ARN id, as
// KeyDestructionID returned it for attrs. The alias of attrs may lead to
// another key by now: that key, its alias and its metadata record are kept.
// Nothing more is done once ctx ends; a call that ended part way can be repeated.
func (b *Backend) DeleteKeyByID(ctx context.Context, attrs *types.KeyAttributes, id string) error {
	if id == "" {
		return &errs.Detail{Err: ErrInvalidKeyID, Detail: "no key ARN"}
	}
	return b.deleteKey(ctx, attrs, id)
}

// describeKey returns what KMS says of the key keyID, or nil when KMS answers
// that there is no such key.
func (b *Backend) describeKey(ctx context.Context, keyID string) (*awstypes.KeyMetadata, error) {
	described, err := b.client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(keyID)})
	var notFound *awstypes.NotFoundException
	if errors.As(err, &notFound) {
		return nil, nil
	}
	if err != nil {
		return nil, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: "describe key " + keyID, Cause: err}
	}
	if described == nil || described.KeyMetadata == nil {
		return nil, &errs.Detail{Err: ErrMalformedResponse, Detail: "DescribeKey " + keyID + " without key metadata"}
	}
	return described.KeyMetadata, nil
}

// checkKeyARN refuses an id that is not the ARN of a key in the region of this
// backend: KMS answers "not found" for a key of another region, also when that
// key is there.
func (b *Backend) checkKeyARN(id string) error {
	parsed, err := arn.Parse(id)
	if err != nil {
		return &errs.Joined{Lead: ErrInvalidKeyID, Detail: id, Cause: err}
	}
	if parsed.Service != "kms" || parsed.AccountID == "" || !strings.HasPrefix(parsed.Resource, "key/") {
		return &errs.Detail{Err: ErrInvalidKeyID, Detail: id + " is not the ARN of a KMS key"}
	}
	if parsed.Region != b.config.Region {
		return &errs.Detail{Err: ErrInvalidRegion, Detail: id + " is not a key in " + b.config.Region}
	}
	return nil
}
