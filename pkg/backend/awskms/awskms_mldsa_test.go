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

//go:build awskms

package awskms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestBackend_GenerateKey_PostQuantumRefusedTyped proves a backend that
// declares no post-quantum parameter set refuses to generate one with
// backend.ErrNotSupported, before anything is created in KMS. The case that
// also names a classical KeyAlgorithm is the one that matters: it must not
// yield the classical key in place of the post-quantum key asked for.
func TestBackend_GenerateKey_PostQuantumRefusedTyped(t *testing.T) {
	created := false
	client := &MockKMSClient{
		CreateKeyFunc: func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			created = true
			return nil, assert.AnError
		},
	}
	b, err := NewBackendWithClient(&Config{
		Region:      "us-east-1",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	caps := b.Capabilities()
	assert.False(t, caps.QuantumSigning)
	assert.False(t, caps.KeyEncapsulation)
	assert.Empty(t, caps.KeyAlgorithms.MLDSA)
	assert.Empty(t, caps.KeyAlgorithms.MLKEM)

	for _, algorithm := range []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44,
		types.QuantumAlgorithmMLDSA65,
		types.QuantumAlgorithmMLDSA87,
		types.QuantumAlgorithmMLKEM512,
		types.QuantumAlgorithmMLKEM768,
		types.QuantumAlgorithmMLKEM1024,
	} {
		for _, classical := range []x509.PublicKeyAlgorithm{x509.UnknownPublicKeyAlgorithm, x509.RSA, x509.ECDSA} {
			t.Run(string(algorithm)+"/"+classical.String(), func(t *testing.T) {
				created = false
				key, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
					CN:                "pq-refused",
					KeyType:           backend.KEY_TYPE_SIGNING,
					StoreType:         backend.STORE_AWSKMS,
					KeyAlgorithm:      classical,
					QuantumAttributes: &types.QuantumAttributes{Algorithm: algorithm},
				})
				require.ErrorIs(t, err, backend.ErrNotSupported)
				assert.Contains(t, err.Error(), string(algorithm))
				assert.Nil(t, key)
				assert.False(t, created, "a refused key must not be created in KMS")
			})
		}
	}
}

// mldsaSetsUnderTest are the three ML-DSA parameter sets.
var mldsaSetsUnderTest = []types.QuantumAlgorithm{
	types.QuantumAlgorithmMLDSA44,
	types.QuantumAlgorithmMLDSA65,
	types.QuantumAlgorithmMLDSA87,
}

// newProbeKey creates the ML-DSA key an administrator would name in
// mldsa_probe_keys and returns its key ID.
func newProbeKey(t *testing.T, client *MockKMSClient, set types.QuantumAlgorithm) string {
	t.Helper()
	created, err := client.CreateKey(context.Background(), &kms.CreateKeyInput{
		KeySpec:  mldsaKeySpecs[set],
		KeyUsage: awstypes.KeyUsageTypeSignVerify,
	})
	require.NoError(t, err)
	return aws.ToString(created.KeyMetadata.KeyId)
}

// newMLDSABackend starts a backend over client with the named probe keys.
func newMLDSABackend(client KMSClient, probeKeys ...string) (*Backend, error) {
	return NewBackendWithClient(&Config{
		Region:         "us-east-1",
		KeyStorage:     storage.New(),
		CertStorage:    storage.New(),
		MLDSAProbeKeys: probeKeys,
	}, client)
}

// mldsaAttrs asks for an ML-DSA signing key.
func mldsaAttrs(cn string, set types.QuantumAlgorithm) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                cn,
		KeyType:           backend.KEY_TYPE_SIGNING,
		StoreType:         backend.STORE_AWSKMS,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: set},
	}
}

// TestBackend_MLDSA_DeclaredSetSignsAndVerifies proves that each declared set
// generates a key whose signatures over the message itself verify with
// crypto/mldsa under the signer's public key and with Backend.Verify, and
// that both refuse them for another message.
func TestBackend_MLDSA_DeclaredSetSignsAndVerifies(t *testing.T) {
	ctx := context.Background()
	client := &MockKMSClient{}
	var probeKeys []string
	for _, set := range mldsaSetsUnderTest {
		probeKeys = append(probeKeys, newProbeKey(t, client, set))
	}
	b, err := newMLDSABackend(client, probeKeys...)
	require.NoError(t, err)

	caps := b.Capabilities()
	assert.True(t, caps.QuantumSigning)
	assert.False(t, caps.KeyEncapsulation)
	require.Equal(t, mldsaSetsUnderTest, caps.KeyAlgorithms.MLDSA)

	for _, set := range caps.KeyAlgorithms.MLDSA {
		t.Run(string(set), func(t *testing.T) {
			attrs := mldsaAttrs("signs-"+string(set), set)
			_, err := b.GenerateKey(ctx, attrs)
			require.NoError(t, err)

			signer, err := b.Signer(ctx, attrs)
			require.NoError(t, err)
			public, ok := signer.Public().(*mldsa.PublicKey)
			require.True(t, ok, "public key is a %T", signer.Public())
			assert.Equal(t, string(set), public.Parameters().String())

			// The longest message the service takes, and not a digest.
			message := bytes.Repeat([]byte("m"), mldsaMaxMessageSize)
			other := bytes.Repeat([]byte("n"), mldsaMaxMessageSize)
			bySigner, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
			require.NoError(t, err)
			byBackend, err := b.Sign(attrs, message)
			require.NoError(t, err)
			for _, signature := range [][]byte{bySigner, byBackend} {
				require.NoError(t, mldsa.Verify(public, message, signature, nil))
				require.NoError(t, b.Verify(attrs, message, signature))
				require.Error(t, mldsa.Verify(public, other, signature, nil))
				require.ErrorIs(t, b.Verify(attrs, other, signature), ErrSignatureFailed)
			}

			tooLong := append(message, 'm')
			_, err = signer.Sign(rand.Reader, tooLong, nil)
			require.ErrorIs(t, err, backend.ErrNotSupported)
			_, err = b.Sign(attrs, tooLong)
			require.ErrorIs(t, err, backend.ErrNotSupported)
			require.ErrorIs(t, b.Verify(attrs, tooLong, bySigner), backend.ErrNotSupported)

			_, err = signer.Sign(rand.Reader, message[:32], crypto.SHA256)
			require.ErrorIs(t, err, ErrInvalidAlgorithm)
			_, err = signer.Sign(rand.Reader, message, &mldsa.Options{Context: "context"})
			require.ErrorIs(t, err, ErrInvalidAlgorithm)
			signature, err := signer.Sign(rand.Reader, message, &mldsa.Options{})
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(public, message, signature, nil))

			// The key is not handed out as a key of another parameter set.
			for _, asked := range mldsaSetsUnderTest {
				if asked != set {
					_, err = b.Signer(ctx, mldsaAttrs(attrs.CN, asked))
					require.ErrorIs(t, err, backend.ErrInvalidKeyType)
				}
			}
		})
	}

	listed, err := b.ListKeys(ctx)
	require.NoError(t, err)
	var sets []types.QuantumAlgorithm
	for _, attrs := range listed {
		require.NotNil(t, attrs.QuantumAttributes, attrs.CN)
		sets = append(sets, attrs.QuantumAttributes.Algorithm)
	}
	assert.ElementsMatch(t, mldsaSetsUnderTest, sets)

	encrypting := mldsaAttrs("encrypts", types.QuantumAlgorithmMLDSA65)
	encrypting.KeyType = backend.KEY_TYPE_ENCRYPTION
	_, err = b.GenerateKey(ctx, encrypting)
	require.ErrorIs(t, err, backend.ErrInvalidKeyType)
	_, err = b.GenerateKey(ctx, &types.KeyAttributes{
		CN:                "kem",
		KeyType:           backend.KEY_TYPE_SIGNING,
		StoreType:         backend.STORE_AWSKMS,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLKEM768},
	})
	require.ErrorIs(t, err, backend.ErrNotSupported)
}

// TestBackend_MLDSA_NotOffered_DeclaresClassicalOnly proves that a backend
// with no probe key named declares classical only and refuses every ML-DSA set
// typed, on an account without the offer and on one that has it.
func TestBackend_MLDSA_NotOffered_DeclaresClassicalOnly(t *testing.T) {
	for name, refuse := range map[string]bool{"account without the offer": true, "account with the offer": false} {
		t.Run(name, func(t *testing.T) {
			client := &MockKMSClient{refuseMLDSA: refuse}
			_, err := client.CreateKey(context.Background(), &kms.CreateKeyInput{
				KeySpec:  awstypes.KeySpecMlDsa65,
				KeyUsage: awstypes.KeyUsageTypeSignVerify,
			})
			if refuse {
				var unsupported *awstypes.UnsupportedOperationException
				require.ErrorAs(t, err, &unsupported)
			} else {
				require.NoError(t, err)
			}

			b, err := newMLDSABackend(client)
			require.NoError(t, err)
			caps := b.Capabilities()
			assert.False(t, caps.QuantumSigning)
			assert.Empty(t, caps.KeyAlgorithms.MLDSA)
			assert.NotEmpty(t, caps.KeyAlgorithms.RSAKeySizes)
			assert.NotEmpty(t, caps.KeyAlgorithms.ECDSACurves)
			for _, set := range mldsaSetsUnderTest {
				_, err := b.GenerateKey(context.Background(), mldsaAttrs("refused", set))
				require.ErrorIs(t, err, backend.ErrNotSupported)
			}
		})
	}
}

// TestBackend_MLDSA_ProbeDeclaresOnlyTheSetsOfItsKeys proves that the
// declaration is the sets of the named keys and nothing beside them, and that
// a set without a key stays refused.
func TestBackend_MLDSA_ProbeDeclaresOnlyTheSetsOfItsKeys(t *testing.T) {
	ctx := context.Background()
	client := &MockKMSClient{}
	key87 := newProbeKey(t, client, types.QuantumAlgorithmMLDSA87)
	key44 := newProbeKey(t, client, types.QuantumAlgorithmMLDSA44)
	second44 := newProbeKey(t, client, types.QuantumAlgorithmMLDSA44)
	const alias = "alias/probe-87"
	_, err := client.CreateAlias(ctx, &kms.CreateAliasInput{AliasName: aws.String(alias), TargetKeyId: aws.String(key87)})
	require.NoError(t, err)

	b, err := newMLDSABackend(client, alias, key44, second44)
	require.NoError(t, err)
	declared := b.Capabilities().KeyAlgorithms.MLDSA
	require.Equal(t, []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA87}, declared)

	declared[0] = types.QuantumAlgorithmMLDSA65
	_, err = b.GenerateKey(ctx, mldsaAttrs("undeclared", types.QuantumAlgorithmMLDSA65))
	require.ErrorIs(t, err, backend.ErrNotSupported, "a caller must not change the declaration")
	_, err = b.GenerateKey(ctx, mldsaAttrs("declared", types.QuantumAlgorithmMLDSA44))
	require.NoError(t, err)
}

// TestBackend_MLDSA_ProbeCreatesNoKey proves that the probe finds out what the
// account offers without a create call.
func TestBackend_MLDSA_ProbeCreatesNoKey(t *testing.T) {
	client := &MockKMSClient{}
	probeKey := newProbeKey(t, client, types.QuantumAlgorithmMLDSA65)
	creates := 0
	client.CreateKeyFunc = func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
		creates++
		return nil, assert.AnError
	}

	b, err := newMLDSABackend(client, probeKey)
	require.NoError(t, err)
	assert.Equal(t, []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA65}, b.Capabilities().KeyAlgorithms.MLDSA)
	assert.Zero(t, creates)
}

// TestBackend_MLDSA_FailedProbeStopsTheStart proves that a named key that
// cannot be read, is no ML-DSA key or fails the round trip stops the start
// with an error that names the key, though the key before it passed.
func TestBackend_MLDSA_FailedProbeStopsTheStart(t *testing.T) {
	const failing = "alias/failing-probe"
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecPublic, err := x509.MarshalPKIXPublicKey(ecKey.Public())
	require.NoError(t, err)

	// The failing key gets the case's answers, every other key the fake's.
	type publicKeyFunc = func(*MockKMSClient) (*kms.GetPublicKeyOutput, error)
	type signFunc = func(*MockKMSClient, *kms.SignInput) (*kms.SignOutput, error)
	readable := func(c *MockKMSClient) (*kms.GetPublicKeyOutput, error) {
		return c.GetPublicKey(context.Background(), &kms.GetPublicKeyInput{KeyId: aws.String(failing)})
	}
	for _, tc := range []struct {
		name      string
		publicKey publicKeyFunc
		sign      signFunc
		want      error
	}{
		{
			name: "cannot be read",
			publicKey: func(*MockKMSClient) (*kms.GetPublicKeyOutput, error) {
				return nil, &awstypes.NotFoundException{Message: aws.String("no such key")}
			},
			want: ErrKeyRetrievalFailed,
		},
		{
			name:      "answers nothing",
			publicKey: func(*MockKMSClient) (*kms.GetPublicKeyOutput, error) { return nil, nil },
			want:      ErrMalformedResponse,
		},
		{
			name: "public key does not parse",
			publicKey: func(*MockKMSClient) (*kms.GetPublicKeyOutput, error) {
				return &kms.GetPublicKeyOutput{PublicKey: []byte("junk")}, nil
			},
			want: ErrKeyRetrievalFailed,
		},
		{
			name: "is no ML-DSA key",
			publicKey: func(*MockKMSClient) (*kms.GetPublicKeyOutput, error) {
				return &kms.GetPublicKeyOutput{PublicKey: ecPublic, KeySpec: awstypes.KeySpecEccNistP256}, nil
			},
			want: ErrUnsupportedKeyType,
		},
		{
			name:      "refuses to sign",
			publicKey: readable,
			sign: func(*MockKMSClient, *kms.SignInput) (*kms.SignOutput, error) {
				return nil, assert.AnError
			},
			want: assert.AnError,
		},
		{
			name:      "signs nothing",
			publicKey: readable,
			sign:      func(*MockKMSClient, *kms.SignInput) (*kms.SignOutput, error) { return nil, nil },
			want:      ErrMalformedResponse,
		},
		{
			name:      "signs something else",
			publicKey: readable,
			sign: func(c *MockKMSClient, in *kms.SignInput) (*kms.SignOutput, error) {
				other := *in
				other.Message = []byte("something else")
				return c.Sign(context.Background(), &other)
			},
			want: ErrSignatureFailed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			keys := &MockKMSClient{}
			passing := newProbeKey(t, keys, types.QuantumAlgorithmMLDSA44)
			_, err := keys.CreateAlias(ctx, &kms.CreateAliasInput{
				AliasName:   aws.String(failing),
				TargetKeyId: aws.String(newProbeKey(t, keys, types.QuantumAlgorithmMLDSA65)),
			})
			require.NoError(t, err)
			client := &MockKMSClient{
				GetPublicKeyFunc: func(ctx context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
					if aws.ToString(in.KeyId) == failing {
						return tc.publicKey(keys)
					}
					return keys.GetPublicKey(ctx, in)
				},
				SignFunc: func(ctx context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
					if aws.ToString(in.KeyId) == failing {
						return tc.sign(keys, in)
					}
					return keys.Sign(ctx, in)
				},
			}

			b, err := newMLDSABackend(client, passing, failing)
			require.Nil(t, b)
			var probe *MLDSAProbeError
			require.ErrorAs(t, err, &probe)
			assert.Equal(t, failing, probe.KeyID)
			assert.Contains(t, err.Error(), failing)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

// TestBackend_MLDSA_ProbeUsesOnlyTheCredentialSource proves the startup probe
// signs its requests with Config.Credentials: a source that refuses stops the
// start with an error that names the probe key and the account, and no request
// goes out with the static or environment keys instead.
func TestBackend_MLDSA_ProbeUsesOnlyTheCredentialSource(t *testing.T) {
	endpoint, requests := newKMSEndpoint(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAENVIRONMENT")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "environment-secret")
	cause := errors.New("role trust policy denies the caller")

	b, err := NewBackend(&Config{
		Region: "us-east-1",
		Credentials: sourceFunc(func(context.Context, string) (*cloudidentity.Credential, error) {
			return nil, &cloudidentity.AuthError{Provider: cloudidentity.ProviderAWS, Account: testAccount, Err: cause}
		}),
		AccessKeyID:     "AKIASTATIC",
		SecretAccessKey: "static-secret",
		Endpoint:        endpoint,
		KeyStorage:      storage.New(),
		CertStorage:     storage.New(),
		MLDSAProbeKeys:  []string{"alias/probe"},
	})
	require.Error(t, err)
	assert.Nil(t, b)
	var failed *MLDSAProbeError
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, "alias/probe", failed.KeyID)
	var refused *cloudidentity.AuthError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, testAccount, refused.Account)
	require.ErrorIs(t, err, cause)
	assert.Empty(t, requests.all(), "no request may go out without the source's credential")
}

// TestConfig_Validate_MLDSAProbeKeys proves that each entry is held to the
// forms isValidKeyID accepts.
func TestConfig_Validate_MLDSAProbeKeys(t *testing.T) {
	config := func(keys ...string) *Config {
		return &Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New(), MLDSAProbeKeys: keys}
	}
	require.NoError(t, config(
		"1234abcd-12ab-34cd-56ef-1234567890ab",
		"arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
		"alias/mldsa-65",
	).Validate())
	for _, bad := range []string{"", "mldsa-65"} {
		err := config("alias/mldsa-65", bad).Validate()
		require.ErrorIs(t, err, ErrInvalidKeyID)
		assert.Contains(t, err.Error(), "mldsa_probe_keys")
	}
}

// reopenMLDSABackend starts a backend over client with the key records in
// store, and makes client describe the keys it keeps, as AWS KMS does.
func reopenMLDSABackend(t *testing.T, client *MockKMSClient, store storage.Backend, probeKeys ...string) *Backend {
	t.Helper()
	client.DescribeKeyFunc = func(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
		key := client.mldsaKey(aws.ToString(in.KeyId))
		if key == nil {
			return nil, &awstypes.NotFoundException{Message: aws.String("no such key")}
		}
		set, _ := mldsaParameterSet(key.PublicKey())
		return &kms.DescribeKeyOutput{KeyMetadata: &awstypes.KeyMetadata{
			KeyId:    in.KeyId,
			KeySpec:  mldsaKeySpecs[set],
			KeyUsage: awstypes.KeyUsageTypeSignVerify,
			KeyState: awstypes.KeyStateEnabled,
		}}, nil
	}
	b, err := NewBackendWithClient(&Config{
		Region:         "us-east-1",
		KeyStorage:     store,
		CertStorage:    storage.New(),
		MLDSAProbeKeys: probeKeys,
	}, client)
	require.NoError(t, err)
	return b
}

// TestBackend_MLDSA_ExistingKeyNeedsAProvedSet proves that a key made while
// its parameter set was proved is refused after a restart that does not prove
// the set, by every operation that uses or adopts it and before AWS KMS signs
// or verifies, and that it works again once the set is proved. It holds with
// the key's record, also for a caller that names no parameter set, and
// without the record.
func TestBackend_MLDSA_ExistingKeyNeedsAProvedSet(t *testing.T) {
	ctx := context.Background()
	const set = types.QuantumAlgorithmMLDSA44
	message := []byte("message")
	client := &MockKMSClient{}
	probe44 := newProbeKey(t, client, set)
	probe87 := newProbeKey(t, client, types.QuantumAlgorithmMLDSA87)
	recorded := storage.New()
	attrs := mldsaAttrs("existing", set)
	first := reopenMLDSABackend(t, client, recorded, probe44)
	_, err := first.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	signature, err := first.Sign(attrs, message)
	require.NoError(t, err)
	unnamed := mldsaAttrs("existing", set)
	unnamed.QuantumAttributes = nil
	unnamed.KeyAlgorithm = x509.ECDSA

	for _, tc := range []struct {
		name  string
		store storage.Backend
		attrs *types.KeyAttributes
	}{
		{"with its record", recorded, attrs},
		{"with its record and no set named", recorded, unnamed},
		{"without its record", storage.New(), attrs},
	} {
		for probes, probeKeys := range map[string][]string{"no probe key": nil, "a probe key of another set": {probe87}} {
			t.Run(tc.name+", "+probes, func(t *testing.T) {
				b := reopenMLDSABackend(t, client, tc.store, probeKeys...)
				client.SignFunc = func(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error) {
					t.Error("AWS KMS was asked to sign")
					return nil, assert.AnError
				}
				client.VerifyFunc = func(context.Context, *kms.VerifyInput, ...func(*kms.Options)) (*kms.VerifyOutput, error) {
					t.Error("AWS KMS was asked to verify")
					return nil, assert.AnError
				}
				defer func() { client.SignFunc, client.VerifyFunc = nil, nil }()

				_, err := b.Signer(ctx, tc.attrs)
				assert.ErrorIs(t, err, backend.ErrNotSupported, "Signer")
				_, err = b.Sign(tc.attrs, message)
				assert.ErrorIs(t, err, backend.ErrNotSupported, "Sign")
				assert.ErrorIs(t, b.Verify(tc.attrs, message, signature), backend.ErrNotSupported, "Verify")
				before, err := storage.ListKeys(ctx, tc.store)
				require.NoError(t, err)
				assert.ErrorIs(t, b.AdoptKey(ctx, tc.attrs), backend.ErrNotSupported, "AdoptKey")
				after, err := storage.ListKeys(ctx, tc.store)
				require.NoError(t, err)
				assert.Equal(t, before, after, "a refused adoption writes no record")
			})
		}
	}

	for name, store := range map[string]storage.Backend{"with its record": recorded, "without its record": storage.New()} {
		t.Run("proved again "+name, func(t *testing.T) {
			b := reopenMLDSABackend(t, client, store, probe44)
			require.NoError(t, b.Verify(attrs, message, signature))
			_, err := b.Sign(attrs, message)
			require.NoError(t, err)
			require.NoError(t, b.AdoptKey(ctx, attrs))
			signer, err := b.Signer(ctx, attrs)
			require.NoError(t, err)
			signed, err := signer.Sign(rand.Reader, message, nil)
			require.NoError(t, err)
			require.NoError(t, b.Verify(attrs, message, signed))
		})
	}
}

// TestBackend_MLDSA_SignAndVerifyRefuseAnotherSet proves that Backend.Sign and
// Backend.Verify refuse a caller that names another parameter set than the
// key's, though both sets are declared, with the key's record and without it,
// and that a key with a record costs no lookup in AWS KMS.
func TestBackend_MLDSA_SignAndVerifyRefuseAnotherSet(t *testing.T) {
	ctx := context.Background()
	message := []byte("message")
	client := &MockKMSClient{}
	probe44 := newProbeKey(t, client, types.QuantumAlgorithmMLDSA44)
	probe87 := newProbeKey(t, client, types.QuantumAlgorithmMLDSA87)
	recorded := storage.New()
	attrs := mldsaAttrs("small", types.QuantumAlgorithmMLDSA44)
	asked := mldsaAttrs("small", types.QuantumAlgorithmMLDSA87)
	_, err := reopenMLDSABackend(t, client, recorded, probe44, probe87).GenerateKey(ctx, attrs)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		store   storage.Backend
		lookups bool
	}{
		{"with its record", recorded, false},
		{"without its record", storage.New(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := reopenMLDSABackend(t, client, tc.store, probe44, probe87)
			if !tc.lookups {
				client.GetPublicKeyFunc = func(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
					t.Error("AWS KMS was asked for the public key")
					return nil, assert.AnError
				}
				defer func() { client.GetPublicKeyFunc = nil }()
			}

			signature, err := b.Sign(attrs, message)
			require.NoError(t, err)
			require.NoError(t, b.Verify(attrs, message, signature))

			_, err = b.Sign(asked, message)
			assert.ErrorIs(t, err, backend.ErrInvalidKeyType, "Sign")
			assert.ErrorIs(t, b.Verify(asked, message, signature), backend.ErrInvalidKeyType, "Verify")
		})
	}
}

// TestBackend_MLDSA_CheckedKeyIsUsedWhenTheAliasMoves proves that a key
// without a record signs and verifies under the ID of the key whose public key
// was checked, though its alias is pointed at a key of another set right after
// the check, also for a signer whose caller names no parameter set, and that an
// answer that names no key, or an alias, is refused.
func TestBackend_MLDSA_CheckedKeyIsUsedWhenTheAliasMoves(t *testing.T) {
	ctx := context.Background()
	const alias = "alias/moved"
	message := []byte("message")
	keys := &MockKMSClient{}
	checked := newProbeKey(t, keys, types.QuantumAlgorithmMLDSA44)
	other := newProbeKey(t, keys, types.QuantumAlgorithmMLDSA87)
	signature, err := keys.mldsaKey(checked).Sign(nil, message, nil)
	require.NoError(t, err)

	var answered *string // the key ID GetPublicKey answers the alias with
	var used []string
	client := &MockKMSClient{
		GetPublicKeyFunc: func(ctx context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			out, err := keys.GetPublicKey(ctx, in)
			if err != nil || aws.ToString(in.KeyId) != alias {
				return out, err
			}
			out.KeyId = answered
			assert.True(t, keys.aliasMLDSAKey(alias, other))
			return out, nil
		},
		SignFunc: func(ctx context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
			used = append(used, aws.ToString(in.KeyId))
			return keys.Sign(ctx, in)
		},
		VerifyFunc: func(ctx context.Context, in *kms.VerifyInput, _ ...func(*kms.Options)) (*kms.VerifyOutput, error) {
			used = append(used, aws.ToString(in.KeyId))
			return keys.Verify(ctx, in)
		},
	}
	b, err := newMLDSABackend(client, checked)
	require.NoError(t, err)
	attrs := mldsaAttrs("moved", types.QuantumAlgorithmMLDSA44)
	unnamed := mldsaAttrs("moved", types.QuantumAlgorithmMLDSA44)
	unnamed.QuantumAttributes = nil
	unnamed.KeyAlgorithm = x509.ECDSA
	signerSigns := func(attrs *types.KeyAttributes) error {
		signer, err := b.Signer(ctx, attrs)
		if err != nil {
			return err
		}
		_, err = signer.Sign(rand.Reader, message, nil)
		return err
	}

	operations := map[string]func() error{
		"Sign": func() error {
			_, err := b.Sign(attrs, message)
			return err
		},
		"Verify":                          func() error { return b.Verify(attrs, message, signature) },
		"the signer's Sign":               func() error { return signerSigns(attrs) },
		"the signer's Sign, no set named": func() error { return signerSigns(unnamed) },
	}
	for name, operation := range operations {
		for _, answer := range []struct {
			name  string
			keyID *string
			want  error
		}{
			{name: "key ID", keyID: aws.String(checked)},
			{name: "key ARN", keyID: aws.String(mockKeyARNPrefix + checked)},
			{name: "alias", keyID: aws.String(alias), want: ErrMalformedResponse},
			{name: "alias ARN", keyID: aws.String("arn:aws:kms:us-east-1:123456789012:" + alias), want: ErrMalformedResponse},
			{name: "no key ID", want: ErrMalformedResponse},
		} {
			t.Run(name+", answer with "+answer.name, func(t *testing.T) {
				require.True(t, keys.aliasMLDSAKey(alias, checked))
				used, answered = nil, answer.keyID
				err := operation()
				if answer.want != nil {
					require.ErrorIs(t, err, answer.want)
					assert.Empty(t, used)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, []string{aws.ToString(answer.keyID)}, used)
			})
		}
	}
}

// TestBackend_ClassicalKeyKeepsItsAlias proves that an RSA or ECDSA key without
// a record signs and verifies under its alias, the name an IAM policy with
// kms:RequestAlias grants the call by, though AWS KMS answers GetPublicKey with
// the ARN of the key.
func TestBackend_ClassicalKeyKeepsItsAlias(t *testing.T) {
	ctx := context.Background()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	digest := make([]byte, crypto.SHA256.Size())

	for _, tc := range []struct {
		algorithm x509.PublicKeyAlgorithm
		public    crypto.PublicKey
	}{
		{x509.RSA, rsaKey.Public()},
		{x509.ECDSA, ecKey.Public()},
	} {
		t.Run(tc.algorithm.String(), func(t *testing.T) {
			der, err := x509.MarshalPKIXPublicKey(tc.public)
			require.NoError(t, err)
			var used []string
			b, err := newMLDSABackend(&MockKMSClient{
				GetPublicKeyFunc: func(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
					return &kms.GetPublicKeyOutput{KeyId: aws.String(mockKeyARNPrefix + "00000000-0000-4000-8000-00000000abcd"), PublicKey: der}, nil
				},
				SignFunc: func(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
					used = append(used, aws.ToString(in.KeyId))
					return &kms.SignOutput{Signature: []byte("signature")}, nil
				},
				VerifyFunc: func(_ context.Context, in *kms.VerifyInput, _ ...func(*kms.Options)) (*kms.VerifyOutput, error) {
					used = append(used, aws.ToString(in.KeyId))
					return &kms.VerifyOutput{SignatureValid: true}, nil
				},
			})
			require.NoError(t, err)
			attrs := &types.KeyAttributes{
				CN:           "classical",
				KeyType:      backend.KEY_TYPE_SIGNING,
				StoreType:    backend.STORE_AWSKMS,
				KeyAlgorithm: tc.algorithm,
				Hash:         crypto.SHA256,
			}

			signer, err := b.Signer(ctx, attrs)
			require.NoError(t, err)
			_, err = signer.Sign(rand.Reader, digest, crypto.SHA256)
			require.NoError(t, err)
			_, err = b.Sign(attrs, digest)
			require.NoError(t, err)
			require.NoError(t, b.Verify(attrs, digest, []byte("signature")))
			assert.Equal(t, []string{"alias/classical", "alias/classical", "alias/classical"}, used)
		})
	}
}

// TestAdoptKey_RecordWithoutSpecReadsTheKey proves that AdoptKey reads the
// spec of a key whose record holds only its ID, also for a caller that names
// no parameter set: a key of an unproved ML-DSA set is refused, a proved and a
// classical one are accepted while they are enabled, and a lookup that fails is
// not taken for one of them.
func TestAdoptKey_RecordWithoutSpecReadsTheKey(t *testing.T) {
	ctx := context.Background()
	const keyID = "00000000-0000-4000-8000-00000000abcd"
	probes := &MockKMSClient{}
	probe44 := newProbeKey(t, probes, types.QuantumAlgorithmMLDSA44)
	unnamed := adoptAttrs("bare")

	for _, tc := range []struct {
		name  string
		attrs *types.KeyAttributes
		spec  awstypes.KeySpec
		state awstypes.KeyState // enabled when empty
		err   error
		want  error
	}{
		{name: "unproved ML-DSA", attrs: unnamed, spec: awstypes.KeySpecMlDsa87, want: backend.ErrNotSupported},
		{name: "unproved ML-DSA, set named", attrs: mldsaAttrs("bare", types.QuantumAlgorithmMLDSA87), spec: awstypes.KeySpecMlDsa87, want: backend.ErrNotSupported},
		{name: "proved ML-DSA", attrs: unnamed, spec: awstypes.KeySpecMlDsa44},
		{name: "proved ML-DSA, set named", attrs: mldsaAttrs("bare", types.QuantumAlgorithmMLDSA44), spec: awstypes.KeySpecMlDsa44},
		{name: "proved ML-DSA pending deletion", attrs: unnamed, spec: awstypes.KeySpecMlDsa44, state: awstypes.KeyStatePendingDeletion, want: ErrAdoptedKeyMismatch},
		{name: "proved ML-DSA disabled", attrs: unnamed, spec: awstypes.KeySpecMlDsa44, state: awstypes.KeyStateDisabled, want: ErrAdoptedKeyMismatch},
		{name: "classical", attrs: unnamed, spec: awstypes.KeySpecEccNistP256},
		{name: "classical pending deletion", attrs: unnamed, spec: awstypes.KeySpecEccNistP256, state: awstypes.KeyStatePendingDeletion, want: ErrAdoptedKeyMismatch},
		{name: "lookup fails", attrs: unnamed, err: assert.AnError, want: assert.AnError},
		{name: "no such key", attrs: unnamed, err: &awstypes.NotFoundException{}, want: backend.ErrKeyNotFound},
		{name: "answer without a spec", attrs: unnamed, want: ErrMalformedResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			client := &MockKMSClient{
				GetPublicKeyFunc: probes.GetPublicKey,
				SignFunc:         probes.Sign,
				DescribeKeyFunc: func(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
					asked = append(asked, aws.ToString(in.KeyId))
					if tc.err != nil {
						return nil, tc.err
					}
					state := tc.state
					if state == "" {
						state = awstypes.KeyStateEnabled
					}
					return &kms.DescribeKeyOutput{KeyMetadata: &awstypes.KeyMetadata{KeyId: in.KeyId, KeySpec: tc.spec, KeyState: state}}, nil
				},
			}
			b, err := newMLDSABackend(client, probe44)
			require.NoError(t, err)
			require.NoError(t, storage.SaveKey(ctx, b.config.KeyStorage, tc.attrs.CN, []byte(`{"key_id":"`+keyID+`"}`)))

			err = b.AdoptKey(ctx, tc.attrs)
			if tc.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
			assert.Equal(t, []string{keyID}, asked)
		})
	}
}

// TestAdoptKey_EmptyDescribeKeyAnswerRefused proves that AdoptKey refuses a
// DescribeKey answer that names no key with ErrMalformedResponse, for a key
// found by its alias and for one whose record holds only its ID, and writes no
// record.
func TestAdoptKey_EmptyDescribeKeyAnswerRefused(t *testing.T) {
	ctx := context.Background()
	const bareRecord = `{"key_id":"00000000-0000-4000-8000-00000000abcd"}`
	for name, answer := range map[string]*kms.DescribeKeyOutput{
		"no answer":   nil,
		"no metadata": {},
		"no key ID":   {KeyMetadata: &awstypes.KeyMetadata{KeySpec: awstypes.KeySpecEccNistP256}},
	} {
		for from, record := range map[string]string{"by alias": "", "by recorded ID": bareRecord} {
			t.Run(name+", "+from, func(t *testing.T) {
				b, err := newMLDSABackend(&MockKMSClient{
					DescribeKeyFunc: func(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
						return answer, nil
					},
				})
				require.NoError(t, err)
				attrs := adoptAttrs("empty")
				if record != "" {
					require.NoError(t, storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, []byte(record)))
				}
				before, err := storage.ListKeys(ctx, b.config.KeyStorage)
				require.NoError(t, err)

				require.ErrorIs(t, b.AdoptKey(ctx, attrs), ErrMalformedResponse)
				after, err := storage.ListKeys(ctx, b.config.KeyStorage)
				require.NoError(t, err)
				assert.Equal(t, before, after)
			})
		}
	}
}

// TestBackend_MLDSA_OtherTenantsKeyRefused proves that AdoptKey, Signer, Sign
// and Verify find an ML-DSA key by its alias for the tenant that owns it only:
// another tenant and a caller without one get ErrKeyNotFound for the same name.
// A record bound to the owner is refused to the other tenant before AWS KMS is
// asked. No refusal signs, verifies or writes a record.
func TestBackend_MLDSA_OtherTenantsKeyRefused(t *testing.T) {
	ctx := context.Background()
	const set = types.QuantumAlgorithmMLDSA44
	message := []byte("message")
	tenantAttrs := func(tenant string) *types.KeyAttributes {
		attrs := mldsaAttrs("shared", set)
		attrs.TenantID = tenant
		return attrs
	}

	keys := &MockKMSClient{}
	owned := newProbeKey(t, keys, set)
	require.True(t, keys.aliasMLDSAKey("alias/xkms-tenant/tenant-a/shared", owned))
	signature, err := keys.mldsaKey(owned).Sign(nil, message, nil)
	require.NoError(t, err)

	var looked, used []string
	client := &MockKMSClient{
		DescribeKeyFunc: func(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			looked = append(looked, aws.ToString(in.KeyId))
			if keys.mldsaKey(aws.ToString(in.KeyId)) == nil {
				return nil, &awstypes.NotFoundException{}
			}
			return &kms.DescribeKeyOutput{KeyMetadata: &awstypes.KeyMetadata{
				KeyId:    aws.String(owned),
				KeySpec:  mldsaKeySpecs[set],
				KeyState: awstypes.KeyStateEnabled,
				KeyUsage: awstypes.KeyUsageTypeSignVerify,
			}}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			looked = append(looked, aws.ToString(in.KeyId))
			if keys.mldsaKey(aws.ToString(in.KeyId)) == nil {
				return nil, &awstypes.NotFoundException{}
			}
			return keys.GetPublicKey(ctx, in)
		},
		SignFunc: func(ctx context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
			used = append(used, aws.ToString(in.KeyId))
			return keys.Sign(ctx, in)
		},
		VerifyFunc: func(ctx context.Context, in *kms.VerifyInput, _ ...func(*kms.Options)) (*kms.VerifyOutput, error) {
			used = append(used, aws.ToString(in.KeyId))
			return keys.Verify(ctx, in)
		},
	}
	operations := map[string]func(*Backend, *types.KeyAttributes) error{
		"AdoptKey": func(b *Backend, attrs *types.KeyAttributes) error { return b.AdoptKey(ctx, attrs) },
		"Signer": func(b *Backend, attrs *types.KeyAttributes) error {
			_, err := b.Signer(ctx, attrs)
			return err
		},
		"Sign": func(b *Backend, attrs *types.KeyAttributes) error {
			_, err := b.Sign(attrs, message)
			return err
		},
		"Verify": func(b *Backend, attrs *types.KeyAttributes) error { return b.Verify(attrs, message, signature) },
	}

	// The owner's record, as AdoptKey writes it.
	owner, err := newMLDSABackend(client, owned)
	require.NoError(t, err)
	require.NoError(t, owner.AdoptKey(ctx, tenantAttrs("tenant-a")))
	ownerRecord, err := storage.GetKey(ctx, owner.config.KeyStorage, "xkms-tenant/tenant-a/shared")
	require.NoError(t, err)

	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			b, err := newMLDSABackend(client, owned)
			require.NoError(t, err)
			require.NoError(t, operation(b, tenantAttrs("tenant-a")), "the owner")

			for _, caller := range []string{"tenant-b", ""} {
				b, err := newMLDSABackend(client, owned)
				require.NoError(t, err)
				used = nil
				require.ErrorIs(t, operation(b, tenantAttrs(caller)), backend.ErrKeyNotFound, "caller %q", caller)
				assert.Empty(t, used)
				records, err := storage.ListKeys(ctx, b.config.KeyStorage)
				require.NoError(t, err)
				assert.Empty(t, records)
			}

			b, err = newMLDSABackend(client, owned)
			require.NoError(t, err)
			require.NoError(t, storage.SaveKey(ctx, b.config.KeyStorage, "xkms-tenant/tenant-b/shared", ownerRecord))
			looked, used = nil, nil
			require.ErrorIs(t, operation(b, tenantAttrs("tenant-b")), ErrMetadataStorage)
			assert.Empty(t, looked)
			assert.Empty(t, used)
		})
	}
}
