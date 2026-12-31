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
	"crypto/mldsa"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// KMSClient defines the interface for AWS KMS operations.
// This interface allows us to mock KMS operations for testing. It lists
// exactly the operations Backend calls; ListAliases, UpdateAlias, DeleteAlias and
// the KMS ListKeys API were removed (go-xkms#705) because no Backend method
// ever called them. Delete now releases a key's alias through DeleteAlias,
// but that stays behind the unexported aliasDeleter interface so custom
// clients written against this contract and MockKMSClient keep satisfying it
// without it -- an unused
// interface method can only be
// covered by a test that calls it directly with no Backend behavior to
// assert, which is coverage padding, not a real test.
type KMSClient interface {
	CreateKey(ctx context.Context, params *kms.CreateKeyInput, optFns ...func(*kms.Options)) (*kms.CreateKeyOutput, error)
	Sign(ctx context.Context, params *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error)
	Verify(ctx context.Context, params *kms.VerifyInput, optFns ...func(*kms.Options)) (*kms.VerifyOutput, error)
	GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	ScheduleKeyDeletion(ctx context.Context, params *kms.ScheduleKeyDeletionInput, optFns ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error)
	DescribeKey(ctx context.Context, params *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	CreateAlias(ctx context.Context, params *kms.CreateAliasInput, optFns ...func(*kms.Options)) (*kms.CreateAliasOutput, error)
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
	Encrypt(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	RotateKeyOnDemand(ctx context.Context, params *kms.RotateKeyOnDemandInput, optFns ...func(*kms.Options)) (*kms.RotateKeyOnDemandOutput, error)
	GetParametersForImport(ctx context.Context, params *kms.GetParametersForImportInput, optFns ...func(*kms.Options)) (*kms.GetParametersForImportOutput, error)
	ImportKeyMaterial(ctx context.Context, params *kms.ImportKeyMaterialInput, optFns ...func(*kms.Options)) (*kms.ImportKeyMaterialOutput, error)
}

// MockKMSClient is a mock implementation of the KMSClient interface for testing.
// Each operation can be customized by setting the corresponding function field.
// Without one, CreateKey creates ML-DSA keys, and CreateAlias, GetPublicKey,
// Sign and Verify serve the keys it created; every other call answers nil.
type MockKMSClient struct {
	CreateKeyFunc              func(ctx context.Context, params *kms.CreateKeyInput, optFns ...func(*kms.Options)) (*kms.CreateKeyOutput, error)
	SignFunc                   func(ctx context.Context, params *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error)
	VerifyFunc                 func(ctx context.Context, params *kms.VerifyInput, optFns ...func(*kms.Options)) (*kms.VerifyOutput, error)
	GetPublicKeyFunc           func(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	ScheduleKeyDeletionFunc    func(ctx context.Context, params *kms.ScheduleKeyDeletionInput, optFns ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error)
	DescribeKeyFunc            func(ctx context.Context, params *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	CreateAliasFunc            func(ctx context.Context, params *kms.CreateAliasInput, optFns ...func(*kms.Options)) (*kms.CreateAliasOutput, error)
	DecryptFunc                func(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
	EncryptFunc                func(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	RotateKeyOnDemandFunc      func(ctx context.Context, params *kms.RotateKeyOnDemandInput, optFns ...func(*kms.Options)) (*kms.RotateKeyOnDemandOutput, error)
	GetParametersForImportFunc func(ctx context.Context, params *kms.GetParametersForImportInput, optFns ...func(*kms.Options)) (*kms.GetParametersForImportOutput, error)
	ImportKeyMaterialFunc      func(ctx context.Context, params *kms.ImportKeyMaterialInput, optFns ...func(*kms.Options)) (*kms.ImportKeyMaterialOutput, error)

	// refuseMLDSA makes CreateKey refuse ML-DSA keys as an account without
	// the offer does.
	refuseMLDSA bool

	mldsaMu      sync.Mutex // guards mldsaKeys and mldsaAliases
	mldsaKeys    map[string]*mldsa.PrivateKey
	mldsaAliases map[string]string
}

// mockMLDSAParameters maps the ML-DSA key specs to their parameter sets.
var mockMLDSAParameters = map[awstypes.KeySpec]mldsa.Parameters{
	awstypes.KeySpecMlDsa44: mldsa.MLDSA44(),
	awstypes.KeySpecMlDsa65: mldsa.MLDSA65(),
	awstypes.KeySpecMlDsa87: mldsa.MLDSA87(),
}

// createMLDSAKey creates and keeps an ML-DSA key.
func (m *MockKMSClient) createMLDSAKey(spec awstypes.KeySpec, usage awstypes.KeyUsageType) (*kms.CreateKeyOutput, error) {
	if m.refuseMLDSA {
		return nil, &awstypes.UnsupportedOperationException{Message: aws.String("key spec " + string(spec) + " is not offered")}
	}
	if usage != awstypes.KeyUsageTypeSignVerify {
		return nil, &awstypes.InvalidKeyUsageException{Message: aws.String("key usage " + string(usage))}
	}
	key, err := mldsa.GenerateKey(mockMLDSAParameters[spec])
	if err != nil {
		return nil, err
	}

	m.mldsaMu.Lock()
	defer m.mldsaMu.Unlock()
	if m.mldsaKeys == nil {
		m.mldsaKeys = make(map[string]*mldsa.PrivateKey)
	}
	id := fmt.Sprintf("00000000-0000-4000-8000-%012x", len(m.mldsaKeys)+1)
	m.mldsaKeys[id] = key
	return &kms.CreateKeyOutput{KeyMetadata: &awstypes.KeyMetadata{
		KeyId:    aws.String(id),
		KeySpec:  spec,
		KeyUsage: usage,
		KeyState: awstypes.KeyStateEnabled,
	}}, nil
}

// mockKeyARNPrefix is the ARN of a kept ML-DSA key up to its key ID.
const mockKeyARNPrefix = "arn:aws:kms:us-east-1:123456789012:key/"

// mldsaKey returns the ML-DSA key under a key ID, a key ARN or an alias, nil
// for none.
func (m *MockKMSClient) mldsaKey(id string) *mldsa.PrivateKey {
	_, key := m.resolveMLDSAKey(id)
	return key
}

// resolveMLDSAKey is mldsaKey with the ARN of the key, which AWS KMS names the
// key by in its answers whatever the request called it.
func (m *MockKMSClient) resolveMLDSAKey(id string) (arn string, key *mldsa.PrivateKey) {
	m.mldsaMu.Lock()
	defer m.mldsaMu.Unlock()
	if target, ok := m.mldsaAliases[id]; ok {
		id = target
	}
	id = strings.TrimPrefix(id, mockKeyARNPrefix)
	return mockKeyARNPrefix + id, m.mldsaKeys[id]
}

// aliasMLDSAKey records an alias of a kept ML-DSA key and reports whether
// there is such a key.
func (m *MockKMSClient) aliasMLDSAKey(alias, id string) bool {
	m.mldsaMu.Lock()
	defer m.mldsaMu.Unlock()
	if m.mldsaKeys[id] == nil {
		return false
	}
	if m.mldsaAliases == nil {
		m.mldsaAliases = make(map[string]string)
	}
	m.mldsaAliases[alias] = id
	return true
}

// checkMLDSARequest refuses what AWS KMS refuses for an ML-DSA key: another
// signing algorithm, a digest, and a message over the size limit.
func checkMLDSARequest(algorithm awstypes.SigningAlgorithmSpec, messageType awstypes.MessageType, message []byte) error {
	if algorithm != awstypes.SigningAlgorithmSpecMlDsaShake256 || messageType != awstypes.MessageTypeRaw || len(message) > 4096 {
		return &awstypes.InvalidKeyUsageException{Message: aws.String(fmt.Sprintf("%s over %s of %d bytes", algorithm, messageType, len(message)))}
	}
	return nil
}

// CreateKey mocks the CreateKey operation.
func (m *MockKMSClient) CreateKey(ctx context.Context, params *kms.CreateKeyInput, optFns ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	if m.CreateKeyFunc != nil {
		return m.CreateKeyFunc(ctx, params, optFns...)
	}
	if _, ok := mockMLDSAParameters[params.KeySpec]; ok {
		return m.createMLDSAKey(params.KeySpec, params.KeyUsage)
	}
	return nil, nil
}

// Sign mocks the Sign operation.
func (m *MockKMSClient) Sign(ctx context.Context, params *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error) {
	if m.SignFunc != nil {
		return m.SignFunc(ctx, params, optFns...)
	}
	if arn, key := m.resolveMLDSAKey(aws.ToString(params.KeyId)); key != nil {
		if err := checkMLDSARequest(params.SigningAlgorithm, params.MessageType, params.Message); err != nil {
			return nil, err
		}
		signature, err := key.Sign(nil, params.Message, nil)
		if err != nil {
			return nil, err
		}
		return &kms.SignOutput{KeyId: aws.String(arn), Signature: signature, SigningAlgorithm: params.SigningAlgorithm}, nil
	}
	return nil, nil
}

// Verify mocks the Verify operation.
func (m *MockKMSClient) Verify(ctx context.Context, params *kms.VerifyInput, optFns ...func(*kms.Options)) (*kms.VerifyOutput, error) {
	if m.VerifyFunc != nil {
		return m.VerifyFunc(ctx, params, optFns...)
	}
	if arn, key := m.resolveMLDSAKey(aws.ToString(params.KeyId)); key != nil {
		if err := checkMLDSARequest(params.SigningAlgorithm, params.MessageType, params.Message); err != nil {
			return nil, err
		}
		if err := mldsa.Verify(key.PublicKey(), params.Message, params.Signature, nil); err != nil {
			return nil, &awstypes.KMSInvalidSignatureException{Message: aws.String(err.Error())}
		}
		return &kms.VerifyOutput{KeyId: aws.String(arn), SignatureValid: true, SigningAlgorithm: params.SigningAlgorithm}, nil
	}
	return nil, nil
}

// GetPublicKey mocks the GetPublicKey operation.
func (m *MockKMSClient) GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	if m.GetPublicKeyFunc != nil {
		return m.GetPublicKeyFunc(ctx, params, optFns...)
	}
	if arn, key := m.resolveMLDSAKey(aws.ToString(params.KeyId)); key != nil {
		der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
		if err != nil {
			return nil, err
		}
		return &kms.GetPublicKeyOutput{KeyId: aws.String(arn), PublicKey: der, KeyUsage: awstypes.KeyUsageTypeSignVerify}, nil
	}
	return nil, nil
}

// ScheduleKeyDeletion mocks the ScheduleKeyDeletion operation.
func (m *MockKMSClient) ScheduleKeyDeletion(ctx context.Context, params *kms.ScheduleKeyDeletionInput, optFns ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	if m.ScheduleKeyDeletionFunc != nil {
		return m.ScheduleKeyDeletionFunc(ctx, params, optFns...)
	}
	return nil, nil
}

// DescribeKey mocks the DescribeKey operation.
func (m *MockKMSClient) DescribeKey(ctx context.Context, params *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if m.DescribeKeyFunc != nil {
		return m.DescribeKeyFunc(ctx, params, optFns...)
	}
	return nil, nil
}

// CreateAlias mocks the CreateAlias operation.
func (m *MockKMSClient) CreateAlias(ctx context.Context, params *kms.CreateAliasInput, optFns ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
	if m.CreateAliasFunc != nil {
		return m.CreateAliasFunc(ctx, params, optFns...)
	}
	if m.aliasMLDSAKey(aws.ToString(params.AliasName), aws.ToString(params.TargetKeyId)) {
		return &kms.CreateAliasOutput{}, nil
	}
	return nil, nil
}

// Decrypt mocks the Decrypt operation.
func (m *MockKMSClient) Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	if m.DecryptFunc != nil {
		return m.DecryptFunc(ctx, params, optFns...)
	}
	return nil, nil
}

// Encrypt mocks the Encrypt operation.
func (m *MockKMSClient) Encrypt(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	if m.EncryptFunc != nil {
		return m.EncryptFunc(ctx, params, optFns...)
	}
	return nil, nil
}

// RotateKeyOnDemand mocks the RotateKeyOnDemand operation.
func (m *MockKMSClient) RotateKeyOnDemand(ctx context.Context, params *kms.RotateKeyOnDemandInput, optFns ...func(*kms.Options)) (*kms.RotateKeyOnDemandOutput, error) {
	if m.RotateKeyOnDemandFunc != nil {
		return m.RotateKeyOnDemandFunc(ctx, params, optFns...)
	}
	return nil, nil
}

// GetParametersForImport mocks the GetParametersForImport operation.
func (m *MockKMSClient) GetParametersForImport(ctx context.Context, params *kms.GetParametersForImportInput, optFns ...func(*kms.Options)) (*kms.GetParametersForImportOutput, error) {
	if m.GetParametersForImportFunc != nil {
		return m.GetParametersForImportFunc(ctx, params, optFns...)
	}
	return nil, nil
}

// ImportKeyMaterial mocks the ImportKeyMaterial operation.
func (m *MockKMSClient) ImportKeyMaterial(ctx context.Context, params *kms.ImportKeyMaterialInput, optFns ...func(*kms.Options)) (*kms.ImportKeyMaterialOutput, error) {
	if m.ImportKeyMaterialFunc != nil {
		return m.ImportKeyMaterialFunc(ctx, params, optFns...)
	}
	return nil, nil
}
