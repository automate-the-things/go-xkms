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

package seal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const sealedRootKeyAWSKMSGolden = "testdata/stored-format/sealed-root-key-awskms-v1.json"

// The AWS KMS sealer's SealedData: KMS's opaque ciphertext blob, the sealing
// key's ID, and the algorithm KMS reported.
var (
	sealedRootKeyAWSKMSFields   = []string{"backend", "ciphertext", "key_id", "metadata"}
	sealedRootKeyAWSKMSMetadata = []string{"awskms:algorithm"}
)

// goldenKMSKeyID is the KMS key the stub service holds.
const goldenKMSKeyID = "arn:aws:kms:us-east-1:000000000000:key/golden"

// goldenKMSCiphertextBlob is the opaque blob the stub service returns for
// the golden root key. The backend stores it as KMS returned it.
var goldenKMSCiphertextBlob = append([]byte("golden-kms-ciphertext-blob:"), bytes.Repeat([]byte{0x06}, 32)...)

// goldenKMSService stubs AWS KMS below the AWS KMS backend: Encrypt answers
// the golden root key with goldenKMSCiphertextBlob, and Decrypt answers that
// blob under that key with the golden root key and refuses anything else as
// KMS does.
func goldenKMSService() *awskms.MockKMSClient {
	return &awskms.MockKMSClient{
		EncryptFunc: func(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
			if !bytes.Equal(in.Plaintext, sealedRootKeyGoldenRootKey) {
				return nil, errors.New("stub KMS: encrypt of a value other than the golden root key")
			}
			return &kms.EncryptOutput{
				CiphertextBlob:      bytes.Clone(goldenKMSCiphertextBlob),
				KeyId:               aws.String(goldenKMSKeyID),
				EncryptionAlgorithm: kmstypes.EncryptionAlgorithmSpecSymmetricDefault,
			}, nil
		},
		DecryptFunc: func(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
			if !bytes.Equal(in.CiphertextBlob, goldenKMSCiphertextBlob) {
				return nil, &kmstypes.InvalidCiphertextException{Message: aws.String("stub KMS: unknown ciphertext blob")}
			}
			if in.KeyId != nil && *in.KeyId != goldenKMSKeyID {
				return nil, &kmstypes.IncorrectKeyException{Message: aws.String("stub KMS: blob is under another key")}
			}
			return &kms.DecryptOutput{
				Plaintext: bytes.Clone(sealedRootKeyGoldenRootKey),
				KeyId:     aws.String(goldenKMSKeyID),
			}, nil
		},
		DescribeKeyFunc: func(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(goldenKMSKeyID)}}, nil
		},
	}
}

// goldenAWSKMSStrategy is the AWS KMS strategy over the AWS KMS backend and
// the stub service, with the sealing key's metadata in the backend's store.
func goldenAWSKMSStrategy(t *testing.T) rootKeyStrategy {
	t.Helper()
	config := &awskms.Config{
		Region:      "us-east-1",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	b, err := awskms.NewBackendWithClient(config, goldenKMSService())
	if err != nil {
		t.Fatalf("AWS KMS backend: %v", err)
	}
	attrs := &types.KeyAttributes{
		CN:                 "golden-root-seal",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_AWSKMS,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	meta, err := json.Marshal(map[string]any{
		"key_id":    goldenKMSKeyID,
		"alias":     "alias/golden-root-seal",
		"algorithm": string(types.SymmetricAES256GCM),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveKey(context.Background(), config.KeyStorage, attrs.CN, meta); err != nil {
		t.Fatalf("seed sealing key metadata: %v", err)
	}
	return NewCloudKMSStrategy(StrategyAWSKMS, b, attrs, nil)
}

// TestSealedRootKeyGolden_AWSKMSBackendOpensTheGoldenBlob reads the
// committed AWS KMS sealed root key with the AWS KMS backend's own unseal.
func TestSealedRootKeyGolden_AWSKMSBackendOpensTheGoldenBlob(t *testing.T) {
	if *updateSealedBlobGolden {
		writeSealedRootKeyGolden(t, sealedRootKeyAWSKMSGolden, goldenAWSKMSStrategy(t))
	}
	sealed := readSealedRootKeyGolden(t, sealedRootKeyAWSKMSGolden, StrategyAWSKMS,
		sealedRootKeyAWSKMSFields, sealedRootKeyAWSKMSMetadata)
	requireGoldenRootKey(t, goldenAWSKMSStrategy(t), sealed)
}

// TestSealedRootKeyGolden_AWSKMSRenamedCiphertextRefuses shows the AWS KMS
// reader depends on the field names: the golden with its ciphertext under
// another name reaches the backend with no blob, which it refuses.
func TestSealedRootKeyGolden_AWSKMSRenamedCiphertextRefuses(t *testing.T) {
	sealed := readSealedRootKeyGolden(t, sealedRootKeyAWSKMSGolden, StrategyAWSKMS,
		sealedRootKeyAWSKMSFields, sealedRootKeyAWSKMSMetadata)
	renamed := renamePayloadField(t, sealed, "ciphertext", "ciphertext_blob")
	_, err := goldenAWSKMSStrategy(t).UnsealRootKey(context.Background(), renamed, Credentials{})
	if !errors.Is(err, types.ErrSealedDataAuthentication) {
		t.Fatalf("UnsealRootKey with ciphertext renamed: err = %v, want a sealed-data authentication error", err)
	}
}

// TestSealedRootKeyGolden_AWSKMSSealerWritesTheGoldenFields holds the AWS
// KMS sealer's fresh output to the golden's payload fields and metadata keys.
func TestSealedRootKeyGolden_AWSKMSSealerWritesTheGoldenFields(t *testing.T) {
	requireSealerWritesFields(t, goldenAWSKMSStrategy(t), StrategyAWSKMS,
		sealedRootKeyAWSKMSFields, sealedRootKeyAWSKMSMetadata)
}
