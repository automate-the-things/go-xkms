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

//go:build integration

package statekeyprovider

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/statekey"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// transports are the transports xkmsctl reaches xkmsd over.
var transports = []string{"unix", "rest", "grpc", "quic", "mcp"}

// headerLine is the protocol header every run writes first.
const headerLine = `{"magic":"OpenTofu-External-Key-Provider","version":1}`

// generateKey makes an AES-256-GCM key-encryption key in go-xkms.
func generateKey(t *testing.T, transport, id string) {
	t.Helper()
	stdout, stderr, err := xkmsctl(transport, nil, "key", "generate", id, "--backend", "software",
		"--key-type", "aes", "--algorithm", "aes-256-gcm", "--key-size", "256")
	if err != nil {
		t.Fatalf("key generate %s: %v\nstdout: %s\nstderr: %s", id, err, stdout, stderr)
	}
}

// provide runs the key provider for key id the way OpenTofu does and
// returns its answer; it fails the test on a refusal.
func provide(t *testing.T, transport, id string, meta *statekey.Metadata, extra ...string) statekey.Output {
	t.Helper()
	stdout, stderr, err := runProvider(t, transport, id, meta, extra...)
	if err != nil {
		t.Fatalf("state-provider %s: %v\nstdout: %s\nstderr: %s", id, err, stdout, stderr)
	}
	header, body, ok := strings.Cut(stdout, "\n")
	if !ok || header != headerLine {
		t.Fatalf("header = %q, want %q", header, headerLine)
	}
	var out statekey.Output
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("decode the answer %q: %v", body, err)
	}
	if out.Meta.ExternalData == nil || out.Meta.ExternalData.KeyID != id {
		t.Fatalf("metadata %+v does not name key %s", out.Meta.ExternalData, id)
	}
	return out
}

// runProvider runs the key provider with null or meta on stdin.
func runProvider(t *testing.T, transport, id string, meta *statekey.Metadata, extra ...string) (string, string, error) {
	t.Helper()
	stdin := []byte("null")
	if meta != nil {
		var err error
		stdin, err = json.Marshal(statekey.Meta{ExternalData: meta})
		if err != nil {
			t.Fatalf("encode the metadata: %v", err)
		}
	}
	return xkmsctl(transport, stdin, append([]string{"key", "state-provider", id, "--backend", "software"}, extra...)...)
}

// assertRefused checks a run that must exit nonzero and write no keys.
func assertRefused(t *testing.T, what, stdout, stderr string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: the provider answered: %s", what, stdout)
	}
	if strings.Contains(stdout, "encryption_key") || strings.Contains(stdout, "decryption_key") {
		t.Fatalf("%s: a refusal wrote keys: %s", what, stdout)
	}
	if !strings.Contains(stderr, "state key provider") {
		t.Fatalf("%s: stderr does not name the refusal: %s", what, stderr)
	}
}

// seal and open stand in for OpenTofu's aes_gcm method over the data keys.
func seal(t *testing.T, key, plaintext []byte) []byte {
	t.Helper()
	aead := newGCM(t, key)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nonce, nonce, plaintext, nil)
}

func open(t *testing.T, key, sealed []byte) []byte {
	t.Helper()
	aead := newGCM(t, key)
	plaintext, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
	if err != nil {
		t.Fatalf("open the state: %v", err)
	}
	return plaintext
}

func newGCM(t *testing.T, key []byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// TestStateRoundTripAndRotation encrypts a state with the first answer's
// key, decrypts it with the key the stored metadata gives back, rotates the
// go-xkms key without touching the stack and decrypts it again.
func TestStateRoundTripAndRotation(t *testing.T) {
	for _, tr := range transports {
		t.Run(tr, func(t *testing.T) {
			id := fmt.Sprintf("tofu-state-%s-%d", tr, time.Now().UnixNano())
			generateKey(t, tr, id)

			first := provide(t, tr, id, nil)
			if len(first.Keys.EncryptionKey) != 32 || first.Keys.DecryptionKey != nil {
				t.Fatalf("first answer keys: %d-byte encryption key, decryption key %v", len(first.Keys.EncryptionKey), first.Keys.DecryptionKey)
			}
			stored := first.Meta.ExternalData
			if stored.DataKey != statekey.DefaultDataKey || stored.KeyVersion == 0 {
				t.Fatalf("metadata = %+v, want %s under a versioned key", stored, statekey.DefaultDataKey)
			}
			state := []byte(`{"version":4,"resources":[]}`)
			sealed := seal(t, first.Keys.EncryptionKey, state)

			second := provide(t, tr, id, stored)
			if !bytes.Equal(second.Keys.DecryptionKey, first.Keys.EncryptionKey) {
				t.Fatal("the stored metadata did not give back the data key")
			}
			if bytes.Equal(second.Keys.EncryptionKey, first.Keys.EncryptionKey) {
				t.Fatal("the provider reused a data key")
			}
			if got := open(t, second.Keys.DecryptionKey, sealed); !bytes.Equal(got, state) {
				t.Fatalf("state = %q, want %q", got, state)
			}

			if stdout, stderr, err := xkmsctl(tr, nil, "key", "rotate", id, "--backend", "software", "--key-type", "aes"); err != nil {
				t.Fatalf("key rotate %s: %v\nstdout: %s\nstderr: %s", id, err, stdout, stderr)
			}
			// The same command, unchanged, after the rotation.
			third := provide(t, tr, id, stored)
			if got := open(t, third.Keys.DecryptionKey, sealed); !bytes.Equal(got, state) {
				t.Fatalf("after rotation state = %q, want %q", got, state)
			}
			if third.Meta.ExternalData.KeyVersion <= stored.KeyVersion {
				t.Fatalf("new metadata key version %d, want above %d after rotation", third.Meta.ExternalData.KeyVersion, stored.KeyVersion)
			}
			fourth := provide(t, tr, id, third.Meta.ExternalData)
			if !bytes.Equal(fourth.Keys.DecryptionKey, third.Keys.EncryptionKey) {
				t.Fatal("metadata wrapped under the rotated version did not give back its data key")
			}
		})
	}
}

// TestDataKeyAlgorithm checks --data-key picks the data key size and an
// unknown algorithm is refused before go-xkms is asked.
func TestDataKeyAlgorithm(t *testing.T) {
	const tr = "rest"
	id := fmt.Sprintf("tofu-state-alg-%d", time.Now().UnixNano())
	generateKey(t, tr, id)
	for alg, size := range map[string]int{"AES-128-GCM": 16, "AES-192-GCM": 24, "AES-256-GCM": 32} {
		out := provide(t, tr, id, nil, "--data-key", alg)
		if len(out.Keys.EncryptionKey) != size || out.Meta.ExternalData.DataKey != alg {
			t.Fatalf("%s: %d-byte key, metadata %s", alg, len(out.Keys.EncryptionKey), out.Meta.ExternalData.DataKey)
		}
		back := provide(t, tr, id, out.Meta.ExternalData, "--data-key", alg)
		if !bytes.Equal(back.Keys.DecryptionKey, out.Keys.EncryptionKey) {
			t.Fatalf("%s: the stored metadata did not give back the data key", alg)
		}
	}
	stdout, stderr, err := runProvider(t, tr, id, nil, "--data-key", "aes-256-gcm")
	assertRefused(t, "lower-case algorithm", stdout, stderr, err)
	stdout, stderr, err = runProvider(t, tr, id, nil, "--data-key", "AES-512-GCM")
	assertRefused(t, "unknown algorithm", stdout, stderr, err)
}

// TestRefusals checks that every refusal exits nonzero and writes no keys.
func TestRefusals(t *testing.T) {
	const tr = "grpc"
	id := fmt.Sprintf("tofu-state-ref-%d", time.Now().UnixNano())
	other := id + "-other"
	generateKey(t, tr, id)
	generateKey(t, tr, other)
	stored := provide(t, tr, id, nil).Meta.ExternalData

	tampered := *stored
	tampered.Ciphertext = append([]byte(nil), stored.Ciphertext...)
	tampered.Ciphertext[0] ^= 0x01
	stdout, stderr, err := runProvider(t, tr, id, &tampered)
	assertRefused(t, "tampered ciphertext", stdout, stderr, err)

	relabelled := *stored
	relabelled.DataKey = "AES-128-GCM"
	stdout, stderr, err = runProvider(t, tr, id, &relabelled)
	assertRefused(t, "relabelled data key", stdout, stderr, err)

	stdout, stderr, err = runProvider(t, tr, other, stored)
	assertRefused(t, "metadata of another key", stdout, stderr, err)

	moved := *stored
	moved.KeyID = other
	stdout, stderr, err = runProvider(t, tr, other, &moved)
	assertRefused(t, "metadata moved to another key", stdout, stderr, err)

	stdout, stderr, err = runProvider(t, tr, id+"-missing", nil)
	assertRefused(t, "missing key", stdout, stderr, err)

	unversioned := *stored
	unversioned.KeyVersion = 0
	stdout, stderr, err = runProvider(t, tr, id, &unversioned)
	assertRefused(t, "metadata without a key version", stdout, stderr, err)
	if !strings.Contains(stderr, "no key version") {
		t.Fatalf("metadata without a key version: stderr does not name the cause: %s", stderr)
	}

	stdout, stderr, err = xkmsctl(tr, []byte(`{"external_data":`), "key", "state-provider", id, "--backend", "software")
	assertRefused(t, "malformed input", stdout, stderr, err)
}

// legacyWrapScript runs the xkmsd beside it as the server itself. On init, the
// first command the harness runs ("init --config <file> ..."), it adds
// crypto.allow_legacy_key_wrap to the configuration both runs read.
const legacyWrapScript = `#!/bin/sh
set -e
if [ "$1" = init ]; then
	printf 'crypto:\n  allow_legacy_key_wrap: true\n' >> "$3"
fi
exec "$(dirname "$0")/xkmsd" "$@"
`

// useLegacyWrapServer points env, for the rest of t, at an xkmsd of its own
// that allows RSA PKCS#1 v1.5.
func useLegacyWrapServer(t *testing.T) {
	t.Helper()
	bin := filepath.Join(filepath.Dir(env.xkmsctl), "xkmsd-legacy-wrap")
	if err := os.WriteFile(bin, []byte(legacyWrapScript), 0o700); err != nil {
		t.Fatal(err)
	}
	useServer(t, bin)
}

// useServer points env, for the rest of t, at an xkmsd of its own that bin
// starts.
func useServer(t *testing.T, bin string, opts ...xkmsdtest.Option) {
	t.Helper()
	server, err := xkmsdtest.Start(bin, t.TempDir(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	suite := env
	t.Cleanup(func() {
		env = suite
		if err := server.Close(); err != nil {
			t.Errorf("stop xkmsd: %v", err)
		}
	})
	env.caFile, env.urls = server.CAFile, server.URLs
	env.adminCert, env.adminKey = server.AdminCert, server.AdminKey
	if err := authBootstrap(server); err != nil {
		t.Fatalf("authenticate as the first-boot admin: %v\n%s", err, server.LogTail(40))
	}
}

// TestRSAKeyRefused checks that the provider itself refuses an RSA key, whose
// encryption drops the additional data. The server here allows that encryption,
// so the refusal cannot be xkmsd's own.
func TestRSAKeyRefused(t *testing.T) {
	const tr = "rest"
	useLegacyWrapServer(t)
	id := fmt.Sprintf("tofu-state-rsa-%d", time.Now().UnixNano())
	stdout, stderr, err := xkmsctl(tr, nil, "key", "generate", id, "--backend", "software",
		"--key-type", "rsa", "--key-size", "2048")
	if err != nil {
		t.Fatalf("key generate %s: %v\nstdout: %s\nstderr: %s", id, err, stdout, stderr)
	}
	stdout, stderr, err = runProvider(t, tr, id, nil)
	assertRefused(t, "RSA key", stdout, stderr, err)
	if !strings.Contains(stderr, "does not authenticate the additional data") {
		t.Fatalf("RSA key: stderr does not name the provider's own refusal: %s", stderr)
	}
}

// policyWriter replaces the crypto policies of the server env points at.
type policyWriter struct {
	revisions map[string]uint64
}

// set stores uses as the whole policy of scope; none clears its limits.
func (w *policyWriter) set(t *testing.T, scope string, uses ...transport.CryptoPolicyUse) {
	t.Helper()
	doc, err := json.Marshal(transport.CryptoPolicyDocument{Uses: uses})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), scope+".json")
	if err := os.WriteFile(path, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := xkmsctl("rest", nil, "crypto-policy", "set", "--scope", scope,
		"--revision", fmt.Sprint(w.revisions[scope]), "--file", path)
	if err != nil {
		t.Fatalf("crypto-policy set %s: %v\nstdout: %s\nstderr: %s", scope, err, stdout, stderr)
	}
	w.revisions[scope]++
}

// TestAlgorithmPolicy checks, on every transport, that the operator's policy
// and the tenant's narrower one pick the data key algorithm, that a name
// outside them is refused, and that a retired name opens until its date.
func TestAlgorithmPolicy(t *testing.T) {
	useServer(t, filepath.Join(filepath.Dir(env.xkmsctl), "xkmsd"), xkmsdtest.WithAllTransports())
	policies := &policyWriter{revisions: map[string]uint64{}}
	const use = string(cryptoagility.UseStateDataKey)
	retire128 := func(until time.Time) transport.CryptoPolicyUse {
		return transport.CryptoPolicyUse{Use: use, Allowed: []string{"AES-192-GCM"},
			Retired: []transport.CryptoPolicyRetirement{{Name: "AES-128-GCM", VerifyUntil: until}}}
	}
	refused := func(t *testing.T, what, cause, stdout, stderr string, err error) {
		t.Helper()
		assertRefused(t, what, stdout, stderr, err)
		if !strings.Contains(stderr, cause) {
			t.Fatalf("%s: stderr does not name the cause %q: %s", what, cause, stderr)
		}
	}
	for _, tr := range transports {
		t.Run(tr, func(t *testing.T) {
			policies.set(t, "tenant")
			policies.set(t, "operator")
			id := fmt.Sprintf("tofu-state-policy-%s-%d", tr, time.Now().UnixNano())
			generateKey(t, tr, id)
			first := provide(t, tr, id, nil, "--data-key", "AES-128-GCM")

			policies.set(t, "operator", transport.CryptoPolicyUse{Use: use, Allowed: []string{"AES-128-GCM", "AES-192-GCM"}})
			if got := provide(t, tr, id, nil); got.Meta.ExternalData.DataKey != "AES-192-GCM" || len(got.Keys.EncryptionKey) != 24 {
				t.Fatalf("under the operator policy: %d-byte %s key, want AES-192-GCM", len(got.Keys.EncryptionKey), got.Meta.ExternalData.DataKey)
			}
			stdout, stderr, err := runProvider(t, tr, id, nil, "--data-key", "AES-256-GCM")
			refused(t, "name outside the operator policy", cryptoagility.ErrNoAllowedAlgorithm.Error(), stdout, stderr, err)
			provide(t, tr, id, nil, "--data-key", "AES-128-GCM")

			policies.set(t, "tenant", retire128(time.Now().Add(time.Hour)))
			stdout, stderr, err = runProvider(t, tr, id, nil, "--data-key", "AES-128-GCM")
			refused(t, "name outside the tenant policy", cryptoagility.ErrNoAllowedAlgorithm.Error(), stdout, stderr, err)
			second := provide(t, tr, id, first.Meta.ExternalData)
			if !bytes.Equal(second.Keys.DecryptionKey, first.Keys.EncryptionKey) {
				t.Fatal("a retired name before its date did not give back the data key")
			}
			if second.Meta.ExternalData.DataKey != "AES-192-GCM" {
				t.Fatalf("the next file is under %s, want AES-192-GCM", second.Meta.ExternalData.DataKey)
			}

			policies.set(t, "tenant", retire128(time.Now().Add(-time.Hour)))
			stdout, stderr, err = runProvider(t, tr, id, first.Meta.ExternalData)
			refused(t, "retired name after its date", cryptoagility.ErrAlgorithmRetired.Error(), stdout, stderr, err)
		})
	}
}

// tofuVersion is the OpenTofu release TestOpenTofu drives, and tofuSHA256
// the SHA-256 of its release zip per platform, from the release's
// tofu_<version>_SHA256SUMS.
const tofuVersion = "1.13.11"

var tofuSHA256 = map[string]string{
	"linux_amd64": "3bbd03884e96daa05e11c94ae3d785ba4506d945993c636868eb9b847e3298ba",
	"linux_arm64": "9ac9aba534832edfa9d667a818841374ec04c3355dd22d746fc3ca66a50f4c6a",
}

// tofuBinary returns the pinned tofu binary, fetched once into the user
// cache and checked against its pinned SHA-256 on every use.
func tofuBinary(t *testing.T) string {
	t.Helper()
	platform := runtime.GOOS + "_" + runtime.GOARCH
	want, ok := tofuSHA256[platform]
	if !ok {
		t.Fatalf("no pinned OpenTofu %s release for %s", tofuVersion, platform)
	}
	zipPath := filepath.Join(tofuCacheDir(t), fmt.Sprintf("tofu_%s_%s.zip", tofuVersion, platform))
	archive, err := os.ReadFile(zipPath)
	if err != nil || sha256Hex(archive) != want {
		archive = downloadTofu(t, platform)
		if err := cacheArchive(zipPath, archive, want); err != nil {
			t.Fatalf("cache OpenTofu %s %s: %v", tofuVersion, platform, err)
		}
	}
	body, err := extractTofu(archive, want)
	if err != nil {
		t.Fatalf("OpenTofu %s %s: %v", tofuVersion, platform, err)
	}
	bin := filepath.Join(t.TempDir(), "tofu")
	if err := os.WriteFile(bin, body, 0o755); err != nil {
		t.Fatalf("write tofu: %v", err)
	}
	return bin
}

// extractTofu returns the tofu binary in the release zip archive. It checks the
// SHA-256 of the very bytes it opens, wherever they came from.
func extractTofu(archive []byte, want string) ([]byte, error) {
	if got := sha256Hex(archive); got != want {
		return nil, fmt.Errorf("release zip: %w: got %s, want %s", errArchiveSHA256, got, want)
	}
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("open the release zip: %w", err)
	}
	for _, f := range zr.File {
		if f.Name != "tofu" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open tofu in the zip: %w", err)
		}
		body, err := io.ReadAll(rc)
		if err = errors.Join(err, rc.Close()); err != nil {
			return nil, fmt.Errorf("read tofu from the zip: %w", err)
		}
		return body, nil
	}
	return nil, errNoTofu
}

// Errors of extractTofu.
var (
	errArchiveSHA256 = errors.New("wrong SHA-256")
	errNoTofu        = errors.New("the release zip has no tofu binary")
)

// TestExtractTofu checks that the binary comes only out of an archive with the
// wanted SHA-256.
func TestExtractTofu(t *testing.T) {
	release := func(name, body string) []byte {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	good := release("tofu", "the binary")
	if body, err := extractTofu(good, sha256Hex(good)); err != nil || string(body) != "the binary" {
		t.Fatalf("extractTofu = %q, %v", body, err)
	}
	if body, err := extractTofu(release("tofu", "another binary"), sha256Hex(good)); !errors.Is(err, errArchiveSHA256) || body != nil {
		t.Fatalf("a valid zip with another SHA-256 gave %q, %v", body, err)
	}
	empty := release("README", "no binary")
	if body, err := extractTofu(empty, sha256Hex(empty)); !errors.Is(err, errNoTofu) || body != nil {
		t.Fatalf("a zip without tofu gave %q, %v", body, err)
	}
	broken := []byte("no zip")
	if body, err := extractTofu(broken, sha256Hex(broken)); !errors.Is(err, zip.ErrFormat) || body != nil {
		t.Fatalf("a file that is no zip gave %q, %v", body, err)
	}
}

// tofuCacheDir returns the directory that keeps the OpenTofu release between
// runs. Without a user cache directory it is the test's own temporary one:
// another user of the machine could write to a fixed path under the shared one.
func tofuCacheDir(t *testing.T) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		return t.TempDir()
	}
	return filepath.Join(cache, "go-xkms-it", "opentofu")
}

// cacheArchive puts archive at path. It writes a new file beside path and
// renames it into place only when that file has the SHA-256 want, so path
// never holds a partial or a wrong archive.
func cacheArchive(path string, archive []byte, want string) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp))
		}
	}()
	_, err = f.Write(archive)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	written, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	if got := sha256Hex(written); got != want {
		return fmt.Errorf("SHA-256 %s, want %s", got, want)
	}
	return os.Rename(tmp, path)
}

// TestTofuCacheDirWithoutUserCache checks that the fallback is a directory of
// the test's own, which goes away with the test.
func TestTofuCacheDirWithoutUserCache(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	if dir, err := os.UserCacheDir(); err == nil {
		t.Fatalf("the user cache directory is still %s", dir)
	}
	var dir string
	t.Run("fallback", func(t *testing.T) {
		dir = tofuCacheDir(t)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("%s is not a directory: %v", dir, err)
		}
		if other := tofuCacheDir(t); other == dir {
			t.Fatalf("the fallback is the fixed path %s", dir)
		}
	})
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s outlives its test: %v", dir, err)
	}
}

// TestCacheArchive checks that an archive with the wrong SHA-256 is not put
// in place and leaves nothing behind, and that a good one is.
func TestCacheArchive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cache", "opentofu")
	path := filepath.Join(dir, "tofu.zip")
	good := []byte("the release")
	want := sha256Hex(good)
	assertCached := func(content []byte) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if content == nil {
			if len(entries) != 0 {
				t.Fatalf("the cache holds %v, want nothing", entries)
			}
			return
		}
		if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
			t.Fatalf("the cache holds %v, want only %s", entries, filepath.Base(path))
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("cached archive = %q, %v, want %q", got, err, content)
		}
	}

	if err := cacheArchive(path, []byte("another file"), want); err == nil {
		t.Fatal("an archive with the wrong SHA-256 was cached")
	}
	assertCached(nil)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Fatalf("cache directory mode = %o, want 700", mode)
	}

	if err := cacheArchive(path, good, want); err != nil {
		t.Fatal(err)
	}
	assertCached(good)
	if err := cacheArchive(path, []byte("another file"), want); err == nil {
		t.Fatal("an archive with the wrong SHA-256 replaced the cached one")
	}
	assertCached(good)
}

func downloadTofu(t *testing.T, platform string) []byte {
	t.Helper()
	url := fmt.Sprintf("https://github.com/opentofu/opentofu/releases/download/v%s/tofu_%s_%s.zip", tofuVersion, tofuVersion, platform)
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("download OpenTofu %s: %v", url, err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatalf("download OpenTofu %s: %v", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download OpenTofu %s: status %d", url, resp.StatusCode)
	}
	return body
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// tofuConfig is a stack with one built-in terraform_data resource (no
// provider to download) whose state and plan files OpenTofu encrypts with
// aes_gcm over the keys of the go-xkms state key provider.
const tofuConfig = `terraform {
  encryption {
    key_provider "external" "xkms" {
      command = %s
    }
    method "aes_gcm" "xkms" {
      keys = key_provider.external.xkms
    }
    state {
      method   = method.aes_gcm.xkms
      enforced = true
    }
    plan {
      method   = method.aes_gcm.xkms
      enforced = true
    }
  }
}

variable "secret" {
  type = string
}

resource "terraform_data" "secret" {
  input = var.secret
}

output "secret" {
  value = terraform_data.secret.output
}
`

// TestOpenTofu drives the pinned OpenTofu through its external key-provider
// hook against xkmsd: init, apply, a key rotation in go-xkms and apply
// again, with a saved plan in between. The state and plan files hold no
// plaintext, and the stack never changes across the rotation. A state whose
// key version is lost opens again once the version is written back.
func TestOpenTofu(t *testing.T) {
	const tr = "rest"
	tofu := tofuBinary(t)
	id := fmt.Sprintf("tofu-e2e-%d", time.Now().UnixNano())
	generateKey(t, tr, id)

	command, err := json.Marshal([]string{env.xkmsctl, "--server", env.urls[tr], "--tls-ca", env.caFile,
		"--tls-cert", env.adminCert, "--tls-key", env.adminKey, "--token", env.token,
		"key", "state-provider", id, "--backend", "software"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(fmt.Sprintf(tofuConfig, command)), 0o600); err != nil {
		t.Fatal(err)
	}
	// An empty CLI configuration: the user's own one (mirrors, credentials)
	// stays out of the test.
	if err := os.WriteFile(filepath.Join(dir, "none.tfrc"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tryRun := func(args ...string) (stdout, stderr string, err error) {
		cmd := exec.Command(tofu, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
			"TF_CLI_CONFIG_FILE="+filepath.Join(dir, "none.tfrc"), "TF_DATA_DIR="+filepath.Join(dir, ".terraform"))
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err = cmd.Run()
		return out.String(), errOut.String(), err
	}
	run := func(args ...string) string {
		t.Helper()
		stdout, stderr, err := tryRun(args...)
		if err != nil {
			t.Fatalf("tofu %s: %v\nstdout: %s\nstderr: %s", strings.Join(args, " "), err, stdout, stderr)
		}
		return stdout
	}
	statePath := filepath.Join(dir, "terraform.tfstate")
	// sealedUnder checks that OpenTofu encrypted the file at path and that it
	// holds no plaintext of secret, and returns the go-xkms key version its
	// stored metadata names.
	sealedUnder := func(path, secret string) uint64 {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		name := filepath.Base(path)
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("%s holds the plaintext %q", name, secret)
		}
		var file struct {
			Meta          map[string][]byte `json:"meta"`
			EncryptedData []byte            `json:"encrypted_data"`
			Resources     json.RawMessage   `json:"resources"`
		}
		if err := json.Unmarshal(raw, &file); err != nil {
			t.Fatalf("%s is not an encrypted file: %v", name, err)
		}
		if len(file.EncryptedData) == 0 || file.Resources != nil {
			t.Fatalf("%s is not encrypted: %s", name, raw)
		}
		var meta statekey.Meta
		if err := json.Unmarshal(file.Meta["key_provider.external.xkms"], &meta); err != nil {
			t.Fatalf("%s: decode the key provider metadata: %v\n%s", name, err, raw)
		}
		if meta.ExternalData == nil || meta.ExternalData.KeyID != id || meta.ExternalData.KeyVersion == 0 {
			t.Fatalf("%s: metadata %+v names no version of key %s", name, meta.ExternalData, id)
		}
		return uint64(meta.ExternalData.KeyVersion)
	}
	assertOutput := func(secret string) {
		t.Helper()
		if got := strings.TrimSpace(run("output", "-raw", "secret")); got != secret {
			t.Fatalf("tofu output secret = %q, want %q", got, secret)
		}
	}

	run("init", "-input=false", "-no-color")
	first := "tofu-secret-one-" + id
	run("apply", "-input=false", "-no-color", "-auto-approve", "-var", "secret="+first)
	oldVersion := sealedUnder(statePath, first)
	assertOutput(first)

	rotate := func() {
		t.Helper()
		if stdout, stderr, err := xkmsctl(tr, nil, "key", "rotate", id, "--backend", "software", "--key-type", "aes"); err != nil {
			t.Fatalf("key rotate %s: %v\nstdout: %s\nstderr: %s", id, err, stdout, stderr)
		}
	}
	rotate()

	// The same stack after the rotation: the state written under the old
	// key version still opens, and the next apply wraps under the new one.
	if got := sealedUnder(statePath, first); got != oldVersion {
		t.Fatalf("the rotation alone moved the state from key version %d to %d", oldVersion, got)
	}
	assertOutput(first)
	second := "tofu-secret-two-" + id
	run("apply", "-input=false", "-no-color", "-auto-approve", "-var", "secret="+second)
	newVersion := sealedUnder(statePath, second)
	if newVersion <= oldVersion {
		t.Fatalf("after the rotation the state is wrapped under key version %d, want above %d", newVersion, oldVersion)
	}
	assertOutput(second)

	third := "tofu-secret-three-" + id
	planPath := filepath.Join(dir, "tfplan")
	run("plan", "-input=false", "-no-color", "-out="+planPath, "-var", "secret="+third)
	if got := sealedUnder(planPath, third); got != newVersion {
		t.Fatalf("the plan is wrapped under key version %d, want %d", got, newVersion)
	}
	run("apply", "-input=false", "-no-color", "-auto-approve", planPath)
	stateVersion := sealedUnder(statePath, third)
	assertOutput(third)

	// A state whose metadata names no key version does not open; writing the
	// version into the file's metadata opens it again.
	setKeyVersion := func(version uint64) {
		t.Helper()
		raw, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var file map[string]json.RawMessage
		var metas map[string][]byte
		var meta statekey.Meta
		const provider = "key_provider.external.xkms"
		if err := json.Unmarshal(raw, &file); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(file["meta"], &metas); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(metas[provider], &meta); err != nil {
			t.Fatal(err)
		}
		meta.ExternalData.KeyVersion = uint32(version)
		if metas[provider], err = json.Marshal(meta); err != nil {
			t.Fatal(err)
		}
		if file["meta"], err = json.Marshal(metas); err != nil {
			t.Fatal(err)
		}
		if raw, err = json.Marshal(file); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, version := range []uint64{0, oldVersion} {
		setKeyVersion(version)
		if stdout, _, err := tryRun("output", "-raw", "secret"); err == nil || strings.Contains(stdout, third) {
			t.Fatalf("a state naming key version %d opened: %v\n%s", version, err, stdout)
		}
	}
	setKeyVersion(stateVersion)
	assertOutput(third)

	// A plan saved before a rotation applies after it with the stack
	// unchanged: the plan and the state both open under the old key version,
	// and the state the apply writes is wrapped under the new one.
	fourth := "tofu-secret-four-" + id
	oldPlanPath := filepath.Join(dir, "tfplan-before-rotation")
	run("plan", "-input=false", "-no-color", "-out="+oldPlanPath, "-var", "secret="+fourth)
	if got := sealedUnder(oldPlanPath, fourth); got != stateVersion {
		t.Fatalf("the plan made before the rotation is wrapped under key version %d, want %d", got, stateVersion)
	}
	rotate()
	if got := sealedUnder(oldPlanPath, fourth); got != stateVersion {
		t.Fatalf("the rotation alone moved the plan from key version %d to %d", stateVersion, got)
	}
	run("apply", "-input=false", "-no-color", "-auto-approve", oldPlanPath)
	if got := sealedUnder(statePath, fourth); got <= stateVersion {
		t.Fatalf("after the old plan the state is wrapped under key version %d, want above %d", got, stateVersion)
	}
	assertOutput(fourth)
}
