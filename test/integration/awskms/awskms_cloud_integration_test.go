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

//go:build cloud_integration && awskms

package integration

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The variables an operator sets to run the live test.
const (
	freeTierVar = "XKMS_CLOUD_TEST_FREE_TIER"
	ceilingVar  = "XKMS_CLOUD_TEST_SPENDING_CEILING_USD"
	accountVar  = "XKMS_CLOUD_TEST_AWS_ACCOUNT_ID"
	keysVar     = "XKMS_CLOUD_TEST_AWS_MLDSA_KEYS"
)

// Values of the tests that reach no cloud service.
const (
	approvedAccount = "111122223333"
	otherAccount    = "444455556666"
	arnKey          = "arn:aws:kms:us-east-1:" + approvedAccount + ":key/11111111-2222-3333-4444-555555555555"
	otherArnKey     = "arn:aws:kms:us-east-1:" + otherAccount + ":key/11111111-2222-3333-4444-555555555555"
	aliasKey        = "alias/live-test-ml-dsa"
)

// cloudRunRefusal returns why the live test must not run, or "" when it may.
//
// The test calls a real account, so found credentials are not enough. The
// operator states that the account is a free-tier account
// (XKMS_CLOUD_TEST_FREE_TIER), which spending ceiling is configured on it
// (XKMS_CLOUD_TEST_SPENDING_CEILING_USD), which account both statements are about
// (XKMS_CLOUD_TEST_AWS_ACCOUNT_ID) and which existing ML-DSA keys the test may
// sign with (XKMS_CLOUD_TEST_AWS_MLDSA_KEYS). The provider enforces the ceiling;
// the test does not measure what it spends. An empty or malformed value refuses.
func cloudRunRefusal(getenv func(string) string) string {
	freeTier, err := strconv.ParseBool(getenv(freeTierVar))
	if err != nil || !freeTier {
		return freeTierVar + " is not true: the live test runs only on a free-tier account"
	}
	ceiling, err := strconv.ParseFloat(getenv(ceilingVar), 64)
	if err != nil || !(ceiling > 0) || math.IsInf(ceiling, 0) {
		return ceilingVar + " is not a positive amount: the live test runs only on an account with a configured spending ceiling"
	}
	if strings.TrimSpace(getenv(accountVar)) == "" {
		return accountVar + " is not set: name the account the opt-in and the spending ceiling are for"
	}
	if len(namedKeys(getenv(keysVar))) == 0 {
		return keysVar + " is not set: name the existing ML-DSA keys to sign with; the live test creates none"
	}
	return ""
}

// namedKeys splits a comma-separated list of key names and drops empty entries.
func namedKeys(list string) []string {
	var keys []string
	for _, key := range strings.Split(list, ",") {
		if key = strings.TrimSpace(key); key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

// accountRefusal returns why the live test must not call AWS KMS, or "" when it
// may: the account the credentials resolve to must be the one the operator
// approved.
func accountRefusal(approved, resolved string) string {
	if approved = strings.TrimSpace(approved); approved == "" {
		return accountVar + " is not set"
	}
	if approved != resolved {
		return accountVar + " is not the account the AWS credentials resolve to"
	}
	return ""
}

// keyRefusal returns why the live test must not use keys, or "" when it may: the
// account of every key named by ARN must be the one the operator approved. A key
// ID or an alias name has no account of its own; AWS KMS looks it up in the
// account the credentials resolve to. The check needs no credential.
func keyRefusal(approved string, keys []string) string {
	approved = strings.TrimSpace(approved)
	for i, key := range keys {
		if !strings.HasPrefix(key, "arn:") {
			continue
		}
		if parts := strings.SplitN(key, ":", 6); len(parts) != 6 || parts[4] != approved {
			return fmt.Sprintf("%s is not the account of key %d of %s", accountVar, i+1, keysVar)
		}
	}
	return ""
}

// TestCloudRunRefusal proves the live test runs only when every statement is
// well formed, and that every refusal names the variable to set.
func TestCloudRunRefusal(t *testing.T) {
	tests := []struct {
		name  string
		env   map[string]string
		names string
	}{
		{"allowed", nil, ""},
		{"allowed-fraction", map[string]string{freeTierVar: "1", ceilingVar: "0.50"}, ""},
		{"unset", map[string]string{freeTierVar: "", ceilingVar: "", accountVar: "", keysVar: ""}, freeTierVar},
		{"opt-in-unset", map[string]string{freeTierVar: ""}, freeTierVar},
		{"opt-in-false", map[string]string{freeTierVar: "false"}, freeTierVar},
		{"opt-in-malformed", map[string]string{freeTierVar: "yes please"}, freeTierVar},
		{"ceiling-unset", map[string]string{ceilingVar: ""}, ceilingVar},
		{"ceiling-zero", map[string]string{ceilingVar: "0"}, ceilingVar},
		{"ceiling-negative", map[string]string{ceilingVar: "-5"}, ceilingVar},
		{"ceiling-malformed", map[string]string{ceilingVar: "$5"}, ceilingVar},
		{"ceiling-nan", map[string]string{ceilingVar: "NaN"}, ceilingVar},
		{"ceiling-infinite", map[string]string{ceilingVar: "Inf"}, ceilingVar},
		{"account-unset", map[string]string{accountVar: ""}, accountVar},
		{"account-blank", map[string]string{accountVar: " "}, accountVar},
		{"keys-unset", map[string]string{keysVar: ""}, keysVar},
		{"keys-blank", map[string]string{keysVar: " , "}, keysVar},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{freeTierVar: "true", ceilingVar: "5", accountVar: approvedAccount, keysVar: arnKey}
			for name, value := range tt.env {
				env[name] = value
			}
			refusal := cloudRunRefusal(func(name string) string { return env[name] })
			if tt.names == "" {
				assert.Empty(t, refusal)
				return
			}
			assert.True(t, strings.HasPrefix(refusal, tt.names+" is not"), refusal)
		})
	}
}

// TestCloudAccountRefusal proves an opt-in holds for the approved account only.
func TestCloudAccountRefusal(t *testing.T) {
	tests := []struct {
		name     string
		approved string
		resolved string
		refusal  string
	}{
		{"same-account", approvedAccount, approvedAccount, ""},
		{"not-named", "", approvedAccount, accountVar + " is not set"},
		{"nothing-resolved", approvedAccount, "", accountVar + " is not the account the AWS credentials"},
		{"other-account", approvedAccount, otherAccount, accountVar + " is not the account the AWS credentials"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refusal := accountRefusal(tt.approved, tt.resolved)
			if tt.refusal == "" {
				assert.Empty(t, refusal)
				return
			}
			assert.Contains(t, refusal, tt.refusal)
		})
	}
}

// TestCloudKeyRefusal proves a key named by ARN must be of the approved account.
func TestCloudKeyRefusal(t *testing.T) {
	tests := []struct {
		name    string
		keys    []string
		refusal string
	}{
		{"same-account", []string{arnKey, aliasKey}, ""},
		{"key-of-other-account", []string{arnKey, otherArnKey}, accountVar + " is not the account of key 2"},
		{"malformed-arn", []string{"arn:aws:kms"}, accountVar + " is not the account of key 1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refusal := keyRefusal(approvedAccount, tt.keys)
			if tt.refusal == "" {
				assert.Empty(t, refusal)
				return
			}
			assert.Contains(t, refusal, tt.refusal)
		})
	}
}

// TestAWSKMSCloudIntegration signs and verifies with existing ML-DSA keys on the
// real AWS KMS. It creates, rotates, changes and deletes no key. AWS may charge
// for the requests.
//
// Prerequisites:
//   - AWS credentials and the keys' region (AWS_REGION or a profile), allowed
//     sts:GetCallerIdentity, kms:GetPublicKey, kms:Sign and kms:Verify
//   - XKMS_CLOUD_TEST_FREE_TIER=true: the account is a free-tier account
//   - XKMS_CLOUD_TEST_SPENDING_CEILING_USD: the ceiling configured on the account
//   - XKMS_CLOUD_TEST_AWS_ACCOUNT_ID: the account both statements are about
//   - XKMS_CLOUD_TEST_AWS_MLDSA_KEYS: comma-separated existing ML-DSA signing
//     keys, each a key ID, a key ARN, an alias name or an alias ARN
//
// Without these variables, or with a key ARN of another account, the test fails
// before it loads a credential. With credentials of another account it fails
// before the first AWS KMS call. The message names the variable to set.
//
// Run with: make integration-test-cloud-aws
func TestAWSKMSCloudIntegration(t *testing.T) {
	live, err := openLiveTest(t.Context())
	if err != nil {
		t.Fatal("the live AWS KMS test did not run: " + err.Error())
	}
	for i, key := range live.keys {
		t.Run(fmt.Sprintf("RealAWS/NamedKey%d", i+1), func(t *testing.T) {
			signWithNamedKey(t, live.client, live.region, key)
		})
	}
}

// liveTest is what the live test signs with.
type liveTest struct {
	client awskms.KMSClient
	region string
	keys   []string
}

// openLiveTest returns what the live test signs with, or an error that says why
// the test must not run. It makes no AWS KMS call, and it loads a credential only
// when no check that needs none refuses.
func openLiveTest(ctx context.Context) (*liveTest, error) {
	if refusal := cloudRunRefusal(os.Getenv); refusal != "" {
		return nil, errors.New(refusal)
	}
	approved, keys := os.Getenv(accountVar), namedKeys(os.Getenv(keysVar))
	if refusal := keyRefusal(approved, keys); refusal != "" {
		return nil, errors.New(refusal)
	}

	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load the AWS configuration: %w", err)
	}
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("failed to resolve the account of the AWS credentials: %w", err)
	}
	if refusal := accountRefusal(approved, aws.ToString(identity.Account)); refusal != "" {
		return nil, errors.New(refusal)
	}
	return &liveTest{client: kms.NewFromConfig(cfg), region: cfg.Region, keys: keys}, nil
}

// signWithNamedKey starts a backend that probes key, and signs and verifies with
// it under the parameter set the backend then declares.
func signWithNamedKey(t *testing.T, client awskms.KMSClient, region, key string) {
	t.Helper()
	const cn = "live-test-ml-dsa"

	// The record maps cn to the existing key, as one made by the backend would,
	// so nothing is created or renamed in AWS KMS.
	keyStorage := storage.New()
	record, err := json.Marshal(map[string]string{"key_id": key})
	require.NoError(t, err)
	require.NoError(t, storage.SaveKey(t.Context(), keyStorage, cn, record))

	b, err := awskms.NewBackendWithClient(&awskms.Config{
		Region:         region,
		KeyStorage:     keyStorage,
		CertStorage:    storage.New(),
		MLDSAProbeKeys: []string{key},
	}, client)
	require.NoError(t, err, "failed to start the AWS KMS backend with the named key")
	defer func() { assert.NoError(t, b.Close()) }()

	sets := b.Capabilities().KeyAlgorithms.MLDSA
	require.Len(t, sets, 1, "the backend must declare the parameter set of the named key")
	attrs := &types.KeyAttributes{
		CN:                cn,
		KeyType:           backend.KEY_TYPE_SIGNING,
		StoreType:         backend.STORE_AWSKMS,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: sets[0]},
	}
	message := []byte("go-xkms live ML-DSA test")
	altered := []byte("go-xkms live ML-DSA test, altered")

	signer, err := b.Signer(t.Context(), attrs)
	require.NoError(t, err)
	public, ok := signer.Public().(*mldsa.PublicKey)
	require.True(t, ok, "the public key is a %T", signer.Public())
	signature, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(public, message, signature, nil))

	signature, err = b.Sign(attrs, message)
	require.NoError(t, err)
	require.NoError(t, b.Verify(attrs, message, signature))
	require.Error(t, b.Verify(attrs, altered, signature), "a signature must not hold for another message")
	t.Logf("signed and verified with %s", sets[0])
}

// fakeAWS answers the STS and KMS calls the live test may make, and fails the
// test on any other.
type fakeAWS struct {
	t       *testing.T
	account string
	keys    map[string]*mldsa.PrivateKey

	mu       sync.Mutex
	stsCalls int
	kmsOps   []string
	signers  map[string]bool
}

// ServeHTTP implements http.Handler.
func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target := r.Header.Get("X-Amz-Target")
	if target == "" {
		if !strings.Contains(string(body), "Action=GetCallerIdentity") {
			f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.stsCalls++
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, f.account)
		return
	}

	var req struct {
		KeyId     string
		Message   []byte
		Signature []byte
	}
	op := strings.TrimPrefix(target, "TrentService.")
	f.mu.Lock()
	f.kmsOps = append(f.kmsOps, op)
	f.mu.Unlock()
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	key := f.keys[req.KeyId]
	if key == nil {
		f.t.Errorf("%s on key %q, which the operator did not name", op, req.KeyId)
		http.Error(w, "unexpected", http.StatusBadRequest)
		return
	}

	resp := map[string]any{"KeyId": req.KeyId, "SigningAlgorithm": "ML_DSA_SHAKE_256"}
	switch op {
	case "GetPublicKey":
		der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp["PublicKey"] = der
		resp["KeyUsage"] = "SIGN_VERIFY"
		resp["KeySpec"] = strings.ReplaceAll(key.PublicKey().Parameters().String(), "-", "_")
		resp["SigningAlgorithms"] = []string{"ML_DSA_SHAKE_256"}
	case "Sign":
		signature, err := key.Sign(rand.Reader, req.Message, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		resp["Signature"] = signature
		f.mu.Lock()
		f.signers[req.KeyId] = true
		f.mu.Unlock()
	case "Verify":
		if mldsa.Verify(key.PublicKey(), req.Message, req.Signature, nil) != nil {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"KMSInvalidSignatureException"}`)
			return
		}
		resp["SignatureValid"] = true
	default:
		f.t.Errorf("the live test called %s", target)
		http.Error(w, "unexpected", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(resp)
}

// newFakeAWS starts a fakeAWS whose credentials belong to account and points the
// AWS SDK at it. It holds an ML-DSA-65 key as arnKey and an ML-DSA-44 key as
// aliasKey.
func newFakeAWS(t *testing.T, account string) *fakeAWS {
	t.Helper()
	fake := &fakeAWS{t: t, account: account, keys: map[string]*mldsa.PrivateKey{}, signers: map[string]bool{}}
	for name, set := range map[string]mldsa.Parameters{arnKey: mldsa.MLDSA65(), aliasKey: mldsa.MLDSA44()} {
		key, err := mldsa.GenerateKey(set)
		require.NoError(t, err)
		fake.keys[name] = key
	}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	setCloudEnv(t, server.URL, map[string]string{
		freeTierVar: "true", ceilingVar: "5", accountVar: approvedAccount, keysVar: arnKey + ", " + aliasKey,
	})
	return fake
}

// setCloudEnv points the AWS SDK at endpoint with static credentials, and sets
// the live test's variables to optIn and to nothing where optIn has none.
func setCloudEnv(t *testing.T, endpoint string, optIn map[string]string) {
	t.Helper()
	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL":                    endpoint,
		"AWS_ENDPOINT_URL_KMS":                "",
		"AWS_ENDPOINT_URL_STS":                "",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "",
		"AWS_ACCESS_KEY_ID":                   "test",
		"AWS_SECRET_ACCESS_KEY":               "test",
		"AWS_SESSION_TOKEN":                   "",
		"AWS_PROFILE":                         "",
		"AWS_REGION":                          "us-east-1",
		"AWS_MAX_ATTEMPTS":                    "1",
		"AWS_CONFIG_FILE":                     "/nonexistent/config",
		"AWS_SHARED_CREDENTIALS_FILE":         "/nonexistent/credentials",
		freeTierVar:                           "",
		ceilingVar:                            "",
		accountVar:                            "",
		keysVar:                               "",
	} {
		t.Setenv(name, value)
	}
	for name, value := range optIn {
		t.Setenv(name, value)
	}
}

// TestAWSKMSCloudIntegration_RefusesWithoutOptIn proves found credentials alone
// do not reach AWS: the live test is refused with the variable to set, before it
// loads a credential. The profile does not exist, so loading one fails with
// another reason.
func TestAWSKMSCloudIntegration_RefusesWithoutOptIn(t *testing.T) {
	tests := []struct {
		name  string
		env   map[string]string
		names string
	}{
		{"nothing-set", nil, freeTierVar},
		{"ceiling-without-opt-in", map[string]string{ceilingVar: "5"}, freeTierVar},
		{"opt-in-without-ceiling", map[string]string{freeTierVar: "true"}, ceilingVar},
		{"opt-in-without-account", map[string]string{freeTierVar: "true", ceilingVar: "5", keysVar: arnKey}, accountVar},
		{"opt-in-without-keys", map[string]string{freeTierVar: "true", ceilingVar: "5", accountVar: approvedAccount}, keysVar},
		{"key-of-other-account", map[string]string{freeTierVar: "true", ceilingVar: "5", accountVar: approvedAccount, keysVar: otherArnKey}, accountVar},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeAWS(t, approvedAccount)
			for _, name := range []string{freeTierVar, ceilingVar, accountVar, keysVar} {
				t.Setenv(name, tt.env[name])
			}
			t.Setenv("AWS_PROFILE", "no-such-profile")

			live, err := openLiveTest(t.Context())
			require.ErrorContains(t, err, tt.names+" is not")
			assert.Nil(t, live)
			assert.Zero(t, fake.stsCalls, "no AWS STS call without the opt-in")
			assert.Empty(t, fake.kmsOps, "no AWS KMS call without the opt-in")
		})
	}
}

// TestAWSKMSCloudIntegration_RefusesAnotherAccount proves an opt-in given for
// one account makes no AWS KMS call with the credentials of another.
func TestAWSKMSCloudIntegration_RefusesAnotherAccount(t *testing.T) {
	fake := newFakeAWS(t, otherAccount)
	live, err := openLiveTest(t.Context())
	require.ErrorContains(t, err, accountVar+" is not the account the AWS credentials resolve to")
	assert.Nil(t, live)
	assert.Equal(t, 1, fake.stsCalls, "the account comes from AWS STS")
	assert.Empty(t, fake.kmsOps, "no AWS KMS call before the account is checked")
}

// TestAWSKMSCloudIntegration_UsesNamedKeysOnly proves the live test signs with
// every named key and makes no call that creates, changes or deletes one.
func TestAWSKMSCloudIntegration_UsesNamedKeysOnly(t *testing.T) {
	fake := newFakeAWS(t, approvedAccount)
	assert.True(t, t.Run("live", TestAWSKMSCloudIntegration), "the live test must run")
	assert.Equal(t, map[string]bool{arnKey: true, aliasKey: true}, fake.signers)
}
