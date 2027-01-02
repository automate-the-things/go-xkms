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

//go:build cloud_integration && gcpkms

package integration

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The variables an operator sets to run the live test. resolvedProjectVar is the
// project the run uses; projectVar is the one the operator approved.
const (
	freeTierVar        = "XKMS_CLOUD_TEST_FREE_TIER"
	ceilingVar         = "XKMS_CLOUD_TEST_SPENDING_CEILING_USD"
	projectVar         = "XKMS_CLOUD_TEST_GCP_PROJECT_ID"
	keysVar            = "XKMS_CLOUD_TEST_GCP_MLDSA_KEYS"
	resolvedProjectVar = "GCP_PROJECT_ID"
)

// Values of the tests that reach no cloud service.
const (
	approvedProject = "approved-project"
	otherProject    = "other-project"
	keyRing         = "projects/" + approvedProject + "/locations/us-central1/keyRings/live-test"
)

// cloudRunRefusal returns why the live test must not run, or "" when it may.
//
// The test calls a real account, so found credentials are not enough. The
// operator states that the account is a free-tier account
// (XKMS_CLOUD_TEST_FREE_TIER), which spending ceiling is configured on it
// (XKMS_CLOUD_TEST_SPENDING_CEILING_USD), which project both statements are about
// (XKMS_CLOUD_TEST_GCP_PROJECT_ID) and which existing ML-DSA keys the test may
// sign with (XKMS_CLOUD_TEST_GCP_MLDSA_KEYS). The provider enforces the ceiling;
// the test does not measure what it spends. The project to use (GCP_PROJECT_ID)
// has no default and must be named too. An empty or malformed value refuses.
func cloudRunRefusal(getenv func(string) string) string {
	freeTier, err := strconv.ParseBool(getenv(freeTierVar))
	if err != nil || !freeTier {
		return freeTierVar + " is not true: the live test runs only on a free-tier account"
	}
	ceiling, err := strconv.ParseFloat(getenv(ceilingVar), 64)
	if err != nil || !(ceiling > 0) || math.IsInf(ceiling, 0) {
		return ceilingVar + " is not a positive amount: the live test runs only on an account with a configured spending ceiling"
	}
	if getenv(resolvedProjectVar) == "" {
		return resolvedProjectVar + " is not set: the live test needs the project that holds the keys"
	}
	if strings.TrimSpace(getenv(projectVar)) == "" {
		return projectVar + " is not set: name the project the opt-in and the spending ceiling are for"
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

// projectRefusal returns why the live test must not call Cloud KMS, or "" when
// it may: the project of the run, and the project of every named key, must be
// the one the operator approved.
func projectRefusal(approved, resolved string, keys []string) string {
	if approved = strings.TrimSpace(approved); approved == "" {
		return projectVar + " is not set"
	}
	if resolved == "" {
		return resolvedProjectVar + " is not set"
	}
	if approved != resolved {
		return projectVar + " is not the project " + resolvedProjectVar + " names"
	}
	for i, name := range keys {
		key, ok := parseKeyVersion(name)
		if !ok {
			return fmt.Sprintf("%s is not a list of key version names: key %d must be projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N", keysVar, i+1)
		}
		if key.project != approved {
			return fmt.Sprintf("%s is not the project of key %d of %s", projectVar, i+1, keysVar)
		}
	}
	return ""
}

// keyVersion holds the parts of a key version's resource name.
type keyVersion struct {
	project, location, keyRing, key string
}

// parseKeyVersion splits the resource name of a key version.
func parseKeyVersion(name string) (keyVersion, bool) {
	p := strings.Split(name, "/")
	if len(p) != 10 || p[0] != "projects" || p[2] != "locations" || p[4] != "keyRings" || p[6] != "cryptoKeys" || p[8] != "cryptoKeyVersions" {
		return keyVersion{}, false
	}
	for _, part := range p {
		if part == "" {
			return keyVersion{}, false
		}
	}
	return keyVersion{project: p[1], location: p[3], keyRing: p[5], key: p[7]}, true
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
		{"unset", map[string]string{freeTierVar: "", ceilingVar: "", projectVar: "", keysVar: "", resolvedProjectVar: ""}, freeTierVar},
		{"only-project-set", map[string]string{freeTierVar: "", ceilingVar: "", projectVar: "", keysVar: ""}, freeTierVar},
		{"opt-in-unset", map[string]string{freeTierVar: ""}, freeTierVar},
		{"opt-in-false", map[string]string{freeTierVar: "false"}, freeTierVar},
		{"opt-in-malformed", map[string]string{freeTierVar: "yes please"}, freeTierVar},
		{"ceiling-unset", map[string]string{ceilingVar: ""}, ceilingVar},
		{"ceiling-zero", map[string]string{ceilingVar: "0"}, ceilingVar},
		{"ceiling-negative", map[string]string{ceilingVar: "-5"}, ceilingVar},
		{"ceiling-malformed", map[string]string{ceilingVar: "$5"}, ceilingVar},
		{"ceiling-nan", map[string]string{ceilingVar: "NaN"}, ceilingVar},
		{"ceiling-infinite", map[string]string{ceilingVar: "Inf"}, ceilingVar},
		{"project-unset", map[string]string{resolvedProjectVar: ""}, resolvedProjectVar},
		{"approved-project-unset", map[string]string{projectVar: ""}, projectVar},
		{"approved-project-blank", map[string]string{projectVar: " "}, projectVar},
		{"keys-unset", map[string]string{keysVar: ""}, keysVar},
		{"keys-blank", map[string]string{keysVar: " , "}, keysVar},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{freeTierVar: "true", ceilingVar: "5", projectVar: approvedProject, resolvedProjectVar: approvedProject, keysVar: keyRing + "/cryptoKeys/a/cryptoKeyVersions/1"}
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

// TestCloudAccountRefusal proves an opt-in holds for the approved project only.
func TestCloudAccountRefusal(t *testing.T) {
	const key = keyRing + "/cryptoKeys/a/cryptoKeyVersions/1"
	otherKey := strings.Replace(key, approvedProject, otherProject, 1)
	tests := []struct {
		name     string
		approved string
		resolved string
		keys     []string
		refusal  string
	}{
		{"same-project", approvedProject, approvedProject, []string{key}, ""},
		{"not-named", "", approvedProject, []string{key}, projectVar + " is not set"},
		{"nothing-resolved", approvedProject, "", []string{key}, resolvedProjectVar + " is not set"},
		{"other-project", approvedProject, otherProject, []string{key}, projectVar + " is not the project " + resolvedProjectVar},
		{"key-of-other-project", approvedProject, approvedProject, []string{key, otherKey}, projectVar + " is not the project of key 2"},
		{"key-without-version", approvedProject, approvedProject, []string{keyRing + "/cryptoKeys/a"}, keysVar + " is not a list of key version names"},
		{"key-with-empty-part", approvedProject, approvedProject, []string{keyRing + "/cryptoKeys//cryptoKeyVersions/1"}, keysVar + " is not a list of key version names"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refusal := projectRefusal(tt.approved, tt.resolved, tt.keys)
			if tt.refusal == "" {
				assert.Empty(t, refusal)
				return
			}
			assert.Contains(t, refusal, tt.refusal)
		})
	}
}

// TestGCPKMSCloudIntegration signs and verifies with existing ML-DSA keys on the
// real Cloud KMS. It creates, rotates, changes and deletes no key and no key
// ring. Google Cloud may charge for the requests.
//
// Prerequisites:
//   - Google Cloud application default credentials that may read the named keys
//     and their versions and sign with them
//   - GCP_PROJECT_ID: the project the run uses
//   - XKMS_CLOUD_TEST_FREE_TIER=true: the project's account is a free-tier account
//   - XKMS_CLOUD_TEST_SPENDING_CEILING_USD: the ceiling configured on it
//   - XKMS_CLOUD_TEST_GCP_PROJECT_ID: the project both statements are about
//   - XKMS_CLOUD_TEST_GCP_MLDSA_KEYS: comma-separated existing ML-DSA key
//     versions, each its key's newest enabled version, as
//     projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N
//
// Without these variables, or for another project, the test fails before it
// loads a credential, and the message names the variable to set.
//
// Run with: make integration-test-cloud-gcp
func TestGCPKMSCloudIntegration(t *testing.T) {
	runLiveTest(t, gcpkms.NewBackend)
}

// backendOpener starts a backend of the live test.
type backendOpener func(context.Context, *gcpkms.Config) (*gcpkms.Backend, error)

// runLiveTest is the live test on the backends open starts.
func runLiveTest(t *testing.T, open backendOpener) {
	t.Helper()
	sign, err := prepareLiveTest(open)
	if err != nil {
		t.Fatal("the live GCP KMS test did not run: " + err.Error())
	}
	sign(t)
}

// prepareLiveTest returns the part of the live test that signs with the named
// keys on the backends open starts, or an error that says why the test must not
// run. It starts no backend itself, so it loads no credential.
func prepareLiveTest(open backendOpener) (func(*testing.T), error) {
	if refusal := cloudRunRefusal(os.Getenv); refusal != "" {
		return nil, errors.New(refusal)
	}
	keys := namedKeys(os.Getenv(keysVar))
	if refusal := projectRefusal(os.Getenv(projectVar), os.Getenv(resolvedProjectVar), keys); refusal != "" {
		return nil, errors.New(refusal)
	}
	return func(t *testing.T) {
		for i, key := range keys {
			t.Run(fmt.Sprintf("RealGCP/NamedKey%d", i+1), func(t *testing.T) {
				signWithNamedKey(t, open, key)
			})
		}
	}, nil
}

// signWithNamedKey starts a backend that probes the key version called name, and
// signs and verifies with its key under the parameter set the backend then
// declares.
func signWithNamedKey(t *testing.T, open backendOpener, name string) {
	t.Helper()
	key, ok := parseKeyVersion(name)
	require.True(t, ok)

	b, err := open(t.Context(), &gcpkms.Config{
		ProjectID:      key.project,
		LocationID:     key.location,
		KeyRingID:      key.keyRing,
		KeyStorage:     storage.New(),
		CertStorage:    storage.New(),
		MLDSAProbeKeys: []string{name},
	})
	require.NoError(t, err, "failed to start the GCP KMS backend with the named key")
	defer func() { assert.NoError(t, b.Close()) }()

	sets := b.Capabilities().KeyAlgorithms.MLDSA
	require.Len(t, sets, 1, "the backend must declare the parameter set of the named key")
	attrs := &types.KeyAttributes{
		CN:                key.key,
		KeyType:           backend.KEY_TYPE_SIGNING,
		StoreType:         backend.STORE_GCPKMS,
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

	signature, err = b.Sign(attrs, message, crypto.Hash(0))
	require.NoError(t, err)
	require.NoError(t, b.Verify(attrs, message, signature))
	require.Error(t, b.Verify(attrs, altered, signature), "a signature must not hold for another message")
	t.Logf("signed and verified with %s", sets[0])
}

// readOnlyKMS records the calls that would create, change or delete a key, and
// refuses them.
type readOnlyKMS struct {
	gcpkms.KMSClient
	refused []string
	signed  []string
}

func (c *readOnlyKMS) refuse(call string) error {
	c.refused = append(c.refused, call)
	return errors.New("the live test must not call " + call)
}

func (c *readOnlyKMS) CreateCryptoKey(context.Context, *kmspb.CreateCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
	return nil, c.refuse("CreateCryptoKey")
}

func (c *readOnlyKMS) CreateCryptoKeyVersion(context.Context, *kmspb.CreateCryptoKeyVersionRequest, ...interface{}) (*kmspb.CryptoKeyVersion, error) {
	return nil, c.refuse("CreateCryptoKeyVersion")
}

func (c *readOnlyKMS) UpdateCryptoKeyPrimaryVersion(context.Context, *kmspb.UpdateCryptoKeyPrimaryVersionRequest, ...interface{}) (*kmspb.CryptoKey, error) {
	return nil, c.refuse("UpdateCryptoKeyPrimaryVersion")
}

func (c *readOnlyKMS) DestroyCryptoKeyVersion(context.Context, *kmspb.DestroyCryptoKeyVersionRequest, ...interface{}) (*kmspb.CryptoKeyVersion, error) {
	return nil, c.refuse("DestroyCryptoKeyVersion")
}

func (c *readOnlyKMS) CreateImportJob(context.Context, *kmspb.CreateImportJobRequest, ...interface{}) (*kmspb.ImportJob, error) {
	return nil, c.refuse("CreateImportJob")
}

func (c *readOnlyKMS) ImportCryptoKeyVersion(context.Context, *kmspb.ImportCryptoKeyVersionRequest, ...interface{}) (*kmspb.CryptoKeyVersion, error) {
	return nil, c.refuse("ImportCryptoKeyVersion")
}

func (c *readOnlyKMS) AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
	c.signed = append(c.signed, req.Name)
	return c.KMSClient.AsymmetricSign(ctx, req, opts...)
}

// setCloudEnv sets the live test's variables to env and to nothing where env has
// none, with credentials that do not exist.
func setCloudEnv(t *testing.T, env map[string]string) {
	t.Helper()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/nonexistent/credentials.json")
	for _, name := range []string{freeTierVar, ceilingVar, projectVar, keysVar, resolvedProjectVar} {
		t.Setenv(name, env[name])
	}
}

// TestGCPKMSCloudIntegration_RefusesWithoutOptIn proves found credentials and a
// project alone do not reach Google Cloud: the live test is refused with the
// variable to set, and starts no backend.
func TestGCPKMSCloudIntegration_RefusesWithoutOptIn(t *testing.T) {
	const key = keyRing + "/cryptoKeys/a/cryptoKeyVersions/1"
	// Each case leaves one statement out, or names another project.
	complete := map[string]string{
		freeTierVar: "true", ceilingVar: "5", projectVar: approvedProject, keysVar: key, resolvedProjectVar: approvedProject,
	}
	tests := []struct {
		name  string
		env   map[string]string
		names string
	}{
		{"opt-in", map[string]string{freeTierVar: ""}, freeTierVar},
		{"ceiling", map[string]string{ceilingVar: ""}, ceilingVar},
		{"approved-project", map[string]string{projectVar: ""}, projectVar},
		{"keys", map[string]string{keysVar: ""}, keysVar},
		{"project", map[string]string{resolvedProjectVar: ""}, resolvedProjectVar},
		{"same-project", map[string]string{resolvedProjectVar: otherProject}, projectVar},
		{"key-of-same-project", map[string]string{keysVar: strings.Replace(key, approvedProject, otherProject, 1)}, projectVar},
	}
	refuses := func(t *testing.T, names string) {
		t.Helper()
		opened := 0
		sign, err := prepareLiveTest(func(context.Context, *gcpkms.Config) (*gcpkms.Backend, error) {
			opened++
			return nil, errors.New("the live test must not start a backend")
		})
		require.Error(t, err)
		assert.True(t, strings.HasPrefix(err.Error(), names+" is not"), err.Error())
		assert.Nil(t, sign)
		assert.Zero(t, opened, "no backend, and so no Cloud KMS call, without the opt-in")
	}

	t.Run("nothing-set", func(t *testing.T) {
		setCloudEnv(t, nil)
		refuses(t, freeTierVar)
	})
	for _, tt := range tests {
		t.Run("without-"+tt.name, func(t *testing.T) {
			setCloudEnv(t, complete)
			for name, value := range tt.env {
				t.Setenv(name, value)
			}
			refuses(t, tt.names)
		})
	}
}

// TestGCPKMSCloudIntegration_UsesNamedKeysOnly proves the live test signs with
// every named key and makes no call that creates, changes or deletes one.
func TestGCPKMSCloudIntegration_UsesNamedKeysOnly(t *testing.T) {
	mock := &gcpkms.MockKMSClient{}
	var keys []string
	for id, algorithm := range map[string]kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
		"a": kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
		"b": kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
	} {
		key, err := mock.CreateCryptoKey(t.Context(), &kmspb.CreateCryptoKeyRequest{
			Parent:      keyRing,
			CryptoKeyId: id,
			CryptoKey: &kmspb.CryptoKey{
				Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
				VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: algorithm},
			},
		})
		require.NoError(t, err)
		keys = append(keys, key.Name+"/cryptoKeyVersions/1")
	}
	setCloudEnv(t, map[string]string{
		freeTierVar: "true", ceilingVar: "5", projectVar: approvedProject, resolvedProjectVar: approvedProject,
		keysVar: strings.Join(keys, ", "),
	})

	client := &readOnlyKMS{KMSClient: mock}
	ran := t.Run("live", func(t *testing.T) {
		runLiveTest(t, func(_ context.Context, cfg *gcpkms.Config) (*gcpkms.Backend, error) {
			return gcpkms.NewBackendWithClient(cfg, client)
		})
	})
	assert.True(t, ran, "the live test must run")
	assert.Empty(t, client.refused)
	assert.Subset(t, keys, client.signed)
	assert.Subset(t, client.signed, keys)
}

// runMake runs a target of the repository's Makefile with GO set to a stand-in
// for the go command and no variable of the live test, and returns its output.
func runMake(t *testing.T, target, goCommand string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "make", "-C", "../../..", target, "GO="+goCommand)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		// The variables of an outer make would reach this one.
		if strings.HasPrefix(name, "MAKE") || name == "MFLAGS" || name == "GNUMAKEFLAGS" ||
			strings.HasPrefix(name, "XKMS_CLOUD_TEST_") || name == resolvedProjectVar {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestCloudTargetLeavesRefusalToTest proves the GCP target reaches the Go test
// with no variable set, so an unconfigured run fails with the test's reason.
func TestCloudTargetLeavesRefusalToTest(t *testing.T) {
	out, err := runMake(t, "integration-test-cloud-gcp", "echo")
	require.NoError(t, err, out)
	assert.Contains(t, out, "./test/integration/gcpkms/")

	// This test binary stands in for the go command and runs only the live test;
	// "--" makes it ignore the arguments the target gives to go.
	setCloudEnv(t, nil)
	out, err = runMake(t, "integration-test-cloud-gcp", os.Args[0]+" -test.run=^TestGCPKMSCloudIntegration$$ --")
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, out)
	assert.Contains(t, out, "the live GCP KMS test did not run: "+freeTierVar+" is not true")
}

// TestCloudOptInTargetNeedsMatch proves the target CI runs fails when go test
// succeeds without running the tests it names.
func TestCloudOptInTargetNeedsMatch(t *testing.T) {
	out, err := runMake(t, "test-cloud-opt-in", "echo")
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, out)
	assert.Contains(t, out, "TestCloudRunRefusal did not run")
}
