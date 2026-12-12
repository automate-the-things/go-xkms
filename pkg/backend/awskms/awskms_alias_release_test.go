//go:build awskms

package awskms

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// aliasKMS models the KMS state the alias release depends on: keys with a
// pending-deletion state, and aliases that keep pointing at a key until they
// are deleted (as real KMS does: scheduling deletion leaves the alias).
type aliasKMS struct {
	*MockKMSClient
	mu           sync.Mutex
	next         int
	pub          map[string][]byte
	pending      map[string]bool
	aliases      map[string]string
	deletedAlias []string
}

func newAliasKMS(t *testing.T) *aliasKMS {
	t.Helper()
	f := &aliasKMS{pub: map[string][]byte{}, pending: map[string]bool{}, aliases: map[string]string{}}
	f.MockKMSClient = &MockKMSClient{
		CreateKeyFunc: func(ctx context.Context, params *kms.CreateKeyInput, optFns ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, err
			}
			der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
			if err != nil {
				return nil, err
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			f.next++
			id := fmt.Sprintf("key-%d", f.next)
			f.pub[id] = der
			return &kms.CreateKeyOutput{KeyMetadata: &awstypes.KeyMetadata{KeyId: aws.String(id)}}, nil
		},
		CreateAliasFunc: func(ctx context.Context, params *kms.CreateAliasInput, optFns ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			name := aws.ToString(params.AliasName)
			if _, ok := f.aliases[name]; ok {
				return nil, &awstypes.AlreadyExistsException{Message: aws.String(name + " exists")}
			}
			f.aliases[name] = aws.ToString(params.TargetKeyId)
			return &kms.CreateAliasOutput{}, nil
		},
		GetPublicKeyFunc: func(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			id, err := f.resolve(aws.ToString(params.KeyId))
			if err != nil {
				return nil, err
			}
			if f.pending[id] {
				return nil, &awstypes.KMSInvalidStateException{Message: aws.String(id + " is pending deletion")}
			}
			return &kms.GetPublicKeyOutput{KeyId: aws.String(id), PublicKey: f.pub[id]}, nil
		},
		DescribeKeyFunc: func(ctx context.Context, params *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			id, err := f.resolve(aws.ToString(params.KeyId))
			if err != nil {
				return nil, err
			}
			state := awstypes.KeyStateEnabled
			if f.pending[id] {
				state = awstypes.KeyStatePendingDeletion
			}
			return &kms.DescribeKeyOutput{KeyMetadata: &awstypes.KeyMetadata{KeyId: aws.String(id), KeyState: state}}, nil
		},
		ScheduleKeyDeletionFunc: func(ctx context.Context, params *kms.ScheduleKeyDeletionInput, optFns ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			id, err := f.resolve(aws.ToString(params.KeyId))
			if err != nil {
				return nil, err
			}
			f.pending[id] = true
			return &kms.ScheduleKeyDeletionOutput{KeyId: aws.String(id)}, nil
		},
	}
	return f
}

// resolve maps an alias or key ID to a key ID; the caller holds f.mu.
func (f *aliasKMS) resolve(keyID string) (string, error) {
	id := keyID
	if strings.HasPrefix(keyID, "alias/") {
		target, ok := f.aliases[keyID]
		if !ok {
			return "", &awstypes.NotFoundException{Message: aws.String(keyID + " not found")}
		}
		id = target
	}
	if _, ok := f.pub[id]; !ok {
		return "", &awstypes.NotFoundException{Message: aws.String(id + " not found")}
	}
	return id, nil
}

func (f *aliasKMS) DeleteAlias(ctx context.Context, params *kms.DeleteAliasInput, optFns ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := aws.ToString(params.AliasName)
	f.deletedAlias = append(f.deletedAlias, name)
	if _, ok := f.aliases[name]; !ok {
		return nil, &awstypes.NotFoundException{Message: aws.String(name + " not found")}
	}
	delete(f.aliases, name)
	return &kms.DeleteAliasOutput{}, nil
}

func newAliasReleaseBackend(t *testing.T, client KMSClient) *Backend {
	t.Helper()
	b, err := NewBackendWithClient(&Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New()}, client)
	if err != nil {
		t.Fatalf("NewBackendWithClient: %v", err)
	}
	return b
}

func TestBackend_DeleteReleasesAliasForReprovisioning(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	b := newAliasReleaseBackend(t, fake)
	attrs := &types.KeyAttributes{CN: "qrdb-login-ca-tenant-a", KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}

	first, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	released := false
	for _, name := range fake.deletedAlias {
		if name == "alias/"+attrs.CN {
			released = true
		}
	}
	if !released {
		t.Fatalf("DeleteAlias calls = %v, want alias/%s released with the key", fake.deletedAlias, attrs.CN)
	}
	if _, err := b.Signer(ctx, attrs); !errors.Is(err, backend.ErrKeyNotFound) {
		t.Fatalf("Signer() after delete error = %v, want ErrKeyNotFound so the tenant can be provisioned again", err)
	}

	second, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("second CreateKey: %v", err)
	}
	if second == first {
		t.Fatalf("second CreateKey returned the deleted key %s", first)
	}
	fake.mu.Lock()
	target := fake.aliases["alias/"+attrs.CN]
	fake.mu.Unlock()
	if target != second {
		t.Fatalf("alias/%s -> %q, want the new key %q", attrs.CN, target, second)
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		t.Fatalf("Signer() for the new key: %v", err)
	}
	if got := signer.(*kmsSigner).keyID; got != second {
		t.Fatalf("Signer() resolved %q, want the new key %q", got, second)
	}
}

func TestBackend_DeleteKeepsAliasOfNewerKey(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	b := newAliasReleaseBackend(t, fake)
	attrs := &types.KeyAttributes{CN: "qrdb-login-ca-tenant-b", KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}

	if _, err := b.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	// A newer generation re-pointed the alias at its own key.
	newer, err := fake.CreateKey(ctx, &kms.CreateKeyInput{})
	if err != nil {
		t.Fatalf("fake CreateKey: %v", err)
	}
	newerID := aws.ToString(newer.KeyMetadata.KeyId)
	fake.mu.Lock()
	fake.aliases["alias/"+attrs.CN] = newerID
	fake.mu.Unlock()

	if err := b.DeleteKey(ctx, attrs); err != nil {
		t.Fatalf("DeleteKey: %v", err)
	}
	fake.mu.Lock()
	target := fake.aliases["alias/"+attrs.CN]
	fake.mu.Unlock()
	if target != newerID {
		t.Fatalf("alias/%s -> %q after deleting the older key, want the newer key %q kept", attrs.CN, target, newerID)
	}
}

func TestBackend_DeleteAliasFailureIsReturned(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	b := newAliasReleaseBackend(t, &failingDeleteAliasKMS{aliasKMS: fake})
	attrs := &types.KeyAttributes{CN: "qrdb-login-ca-tenant-c", KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}

	if _, err := b.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey() error = nil, want the alias release failure returned")
	}
}

// denyScheduleKMS refuses ScheduleKeyDeletion with an access-denied error.
type denyScheduleKMS struct{ *aliasKMS }

func (d *denyScheduleKMS) ScheduleKeyDeletion(ctx context.Context, params *kms.ScheduleKeyDeletionInput, optFns ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	return nil, errors.New("AccessDeniedException: kms:ScheduleKeyDeletion denied")
}

func TestBackend_AliasOnlyDeleteScheduleFailureKeepsKeyReachable(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	b := newAliasReleaseBackend(t, &denyScheduleKMS{aliasKMS: fake})
	attrs := &types.KeyAttributes{CN: "qrdb-login-ca-tenant-d", KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}

	keyID, err := b.CreateKey(attrs)
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	// No local metadata: getKeyID falls back to alias/<cn>.
	if err := storage.DeleteKey(ctx, b.config.KeyStorage, attrs.CN); err != nil {
		t.Fatalf("remove metadata: %v", err)
	}
	if err := b.DeleteKey(ctx, attrs); err == nil {
		t.Fatal("DeleteKey() error = nil, want the ScheduleKeyDeletion failure returned")
	}
	fake.mu.Lock()
	target, ok := fake.aliases["alias/"+attrs.CN]
	pending := fake.pending[keyID]
	fake.mu.Unlock()
	if !ok || target != keyID {
		t.Fatalf("alias/%s -> %q (present=%v), want it still on the enabled key %q", attrs.CN, target, ok, keyID)
	}
	if pending {
		t.Fatalf("key %q went pending deletion although scheduling failed", keyID)
	}
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		t.Fatalf("Signer() after the failed delete: %v, want the key still reachable", err)
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatalf("marshal signer public key: %v", err)
	}
	fake.mu.Lock()
	want := fake.pub[keyID]
	fake.mu.Unlock()
	if !bytes.Equal(der, want) {
		t.Fatalf("Signer() after the failed delete is not over the still-enabled key %q", keyID)
	}
}

// failingDeleteAliasKMS refuses every alias deletion with an access denial.
type failingDeleteAliasKMS struct{ *aliasKMS }

func (f *failingDeleteAliasKMS) DeleteAlias(ctx context.Context, params *kms.DeleteAliasInput, optFns ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	return nil, &awstypes.KMSInternalException{Message: aws.String("denied")}
}

// noAliasDeleteKMS is a custom client written against the exported KMSClient
// contract: it exposes only KMSClient's methods, so it has no DeleteAlias.
type noAliasDeleteKMS struct {
	KMSClient
}

// TestKMSClient_ContractHasNoDeleteAlias keeps alias deletion out of the
// exported client contract: custom clients passed to NewBackendWithClient
// keep satisfying it.
func TestKMSClient_ContractHasNoDeleteAlias(t *testing.T) {
	if _, ok := reflect.TypeOf((*KMSClient)(nil)).Elem().MethodByName("DeleteAlias"); ok {
		t.Fatal("KMSClient lists DeleteAlias: alias deletion must stay behind an unexported interface")
	}
}

// TestMockKMSClient_ExportsNoAliasDeletion keeps the alias-deletion fake in
// test files: the exported mock carries only KMSClient's operations.
func TestMockKMSClient_ExportsNoAliasDeletion(t *testing.T) {
	mock := reflect.TypeOf(&MockKMSClient{})
	if _, ok := mock.MethodByName("DeleteAlias"); ok {
		t.Error("MockKMSClient exports DeleteAlias; alias deletion fakes belong in _test.go wrappers")
	}
	if _, ok := mock.Elem().FieldByName("DeleteAliasFunc"); ok {
		t.Error("MockKMSClient exports DeleteAliasFunc; alias deletion fakes belong in _test.go wrappers")
	}
}

// TestBackend_DeleteWithoutAliasDeleterIsUnsupported covers a custom client
// without DeleteAlias: Delete of a key whose alias it would have to release
// fails with an unsupported error before it schedules anything, so the key
// stays reachable and nothing is half deleted.
func TestBackend_DeleteWithoutAliasDeleterIsUnsupported(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	b := newAliasReleaseBackend(t, noAliasDeleteKMS{KMSClient: fake})
	attrs := &types.KeyAttributes{CN: "custom-client-key", KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}

	if _, err := b.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	err := b.DeleteKey(ctx, attrs)
	if !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("DeleteKey error = %v, want errors.ErrUnsupported for a client without DeleteAlias", err)
	}
	fake.mu.Lock()
	pending := len(fake.pending)
	deleted := len(fake.deletedAlias)
	fake.mu.Unlock()
	if pending != 0 || deleted != 0 {
		t.Fatalf("pending deletions = %d, deleted aliases = %d, want none after an unsupported Delete", pending, deleted)
	}
	if _, err := b.Signer(ctx, attrs); err != nil {
		t.Fatalf("Signer() after the refused Delete: %v, want the key still reachable", err)
	}
}

// pausingAliasKMS holds its first DeleteAlias call, which Delete makes right
// after its final alias check, until resume is closed.
type pausingAliasKMS struct {
	*aliasKMS
	once   sync.Once
	paused chan struct{}
	resume chan struct{}
}

func (p *pausingAliasKMS) DeleteAlias(ctx context.Context, params *kms.DeleteAliasInput, optFns ...func(*kms.Options)) (*kms.DeleteAliasOutput, error) {
	first := false
	p.once.Do(func() { first = true })
	if first {
		close(p.paused)
		<-p.resume
	}
	return p.aliasKMS.DeleteAlias(ctx, params, optFns...)
}

// TestBackend_PausedDeleteKeepsReplacementAlias pauses one Delete after its
// final alias check while a second backend instance deletes the same CN and
// creates a replacement; the paused Delete must not remove the replacement's
// alias or metadata.
func TestBackend_PausedDeleteKeepsReplacementAlias(t *testing.T) {
	ctx := context.Background()
	fake := newAliasKMS(t)
	client := &pausingAliasKMS{aliasKMS: fake, paused: make(chan struct{}), resume: make(chan struct{})}
	keys := storage.New()
	cfg := func() *Config {
		return &Config{Region: "us-east-1", KeyStorage: keys, CertStorage: storage.New()}
	}
	b1, err := NewBackendWithClient(cfg(), client)
	if err != nil {
		t.Fatalf("NewBackendWithClient: %v", err)
	}
	b2, err := NewBackendWithClient(cfg(), client)
	if err != nil {
		t.Fatalf("NewBackendWithClient: %v", err)
	}
	attrs := &types.KeyAttributes{CN: "qrdb-login-ca-tenant-race", KeyType: backend.KEY_TYPE_SIGNING, KeyAlgorithm: x509.ECDSA, StoreType: backend.STORE_AWSKMS}
	if _, err := b1.CreateKey(attrs); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- b1.DeleteKey(ctx, attrs) }()
	<-client.paused

	type result struct {
		delErr error
		newID  string
		newErr error
	}
	secondDone := make(chan result, 1)
	go func() {
		var r result
		r.delErr = b2.DeleteKey(ctx, attrs)
		r.newID, r.newErr = b2.CreateKey(attrs)
		secondDone <- r
	}()

	var second result
	finished := false
	select {
	case second = <-secondDone:
		finished = true
	case <-time.After(200 * time.Millisecond):
	}
	close(client.resume)
	if err := <-firstDone; err != nil {
		t.Fatalf("paused DeleteKey: %v", err)
	}
	if !finished {
		second = <-secondDone
	}
	if second.delErr != nil && !errors.Is(second.delErr, backend.ErrKeyNotFound) {
		t.Fatalf("second DeleteKey: %v", second.delErr)
	}
	if second.newErr != nil {
		t.Fatalf("replacement CreateKey: %v", second.newErr)
	}

	fake.mu.Lock()
	target, ok := fake.aliases["alias/"+attrs.CN]
	fake.mu.Unlock()
	if !ok || target != second.newID {
		t.Fatalf("alias/%s -> %q (present=%v), want the replacement key %q kept", attrs.CN, target, ok, second.newID)
	}
	if _, err := storage.GetKey(ctx, keys, attrs.CN); err != nil {
		t.Fatalf("replacement metadata: %v, want it kept", err)
	}
	signer, err := b2.Signer(ctx, attrs)
	if err != nil {
		t.Fatalf("Signer() for the replacement key: %v", err)
	}
	if got := signer.(*kmsSigner).keyID; got != second.newID {
		t.Fatalf("Signer() resolved %q, want the replacement key %q", got, second.newID)
	}
}
