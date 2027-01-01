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

//go:build integration && pkcs11

// Package androidsigning signs an Android App Bundle and an APK with a key
// held in a running xkmsd, the way
// docs/pkcs11-provider-module/android-signing.md tells an operator to: the
// JDK's keytool and jarsigner and the Android SDK's apksigner load the
// PKCS#11 module, in remote mode, through Java's SunPKCS11 provider.
package androidsigning

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

const (
	repoRoot = "../../../.."
	alias    = "release"
	soPIN    = "so-pin-3662"
	userPIN  = "user-pin-3662"
	wrongPIN = "wrong-pin-3662"

	// apksignerJar is where the devcontainer image installs apksigner;
	// APKSIGNER_JAR overrides it.
	apksignerJar = "/usr/local/lib/android/apksigner.jar"

	// androidManifest is a compiled (binary XML) manifest, from which apksigner
	// reads the lowest Android version. It is the AndroidManifest.xml that
	// "aapt2 link" of the build-tools r36 wrote, against a framework package
	// that declares only the attribute minSdkVersion (0x0101020c), from
	//
	//	<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
	//	  <uses-sdk android:minSdkVersion="24" />
	//	  <application />
	//	</manifest>
	androidManifest = "testdata/AndroidManifest.xml"

	toolTimeout = 3 * time.Minute
)

// signer runs the Java tools against one xkmsd.
type signer struct {
	server   *xkmsdtest.Server
	dir      string
	library  string
	provider string // the SunPKCS11 configuration file
	security string // the java.security overlay that registers the provider
	apkJar   string
}

// newSigner starts an xkmsd, builds the module and writes the Java
// configuration of the runbook.
func newSigner(t *testing.T) *signer {
	t.Helper()
	apkJar := os.Getenv("APKSIGNER_JAR")
	if apkJar == "" {
		apkJar = apksignerJar
	}
	require.FileExists(t, apkJar, "apksigner.jar of the Android SDK build-tools; set APKSIGNER_JAR")

	dir := t.TempDir()
	s := &signer{
		dir:      dir,
		library:  filepath.Join(dir, "libxkms_pkcs11.so"),
		provider: filepath.Join(dir, "xkms-pkcs11.cfg"),
		security: filepath.Join(dir, "xkms.security"),
		apkJar:   apkJar,
	}
	build := exec.Command("go", "build", "-buildvcs=false", "-buildmode=c-shared", "-o", s.library, "./cmd/pkcs11-module")
	build.Dir = repoRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=1", "GOWORK=off")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "build the module: %s", out)

	xkmsd := filepath.Join(dir, "xkmsd")
	require.NoError(t, xkmsdtest.Build(repoRoot, "codec_cbor codec_json codec_msgpack", xkmsd, "./cmd/xkmsd"))
	s.server, err = xkmsdtest.Start(xkmsd, filepath.Join(dir, "server"), xkmsdtest.WithAllTransports())
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := s.server.Close(); err != nil {
			t.Errorf("stop xkmsd: %v", err)
		}
	})

	s.write(t, s.provider, `name = xkms
library = `+s.library+`
slotListIndex = 0
attributes(generate, CKO_PRIVATE_KEY, CKK_RSA) = {
  CKA_SIGN = true
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
}
`)
	s.write(t, s.security, "security.provider.13=SunPKCS11 "+s.provider+"\n")
	return s
}

func (s *signer) write(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// withoutModuleSettings returns env without the module's XKMS_PKCS11_*
// settings; env itself stays as it is.
func withoutModuleSettings(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool {
		return strings.HasPrefix(kv, "XKMS_PKCS11_")
	})
}

// environ is the environment without the module's own settings. The
// devcontainer sets some for the other module suites, XKMS_PKCS11_AUTO_INIT_TOKEN
// and its PINs among them, and this suite makes its token itself.
func environ() []string {
	return withoutModuleSettings(os.Environ())
}

// run runs a tool with the module's remote-mode settings and the PINs in its
// environment, and none of the caller's module settings. No PIN may appear in
// its arguments.
func (s *signer) run(t *testing.T, pin, name string, args ...string) (string, error) {
	t.Helper()
	for _, arg := range args {
		for _, secret := range []string{soPIN, userPIN, wrongPIN} {
			require.NotContains(t, arg, secret, "%s: a PIN is on the command line", name)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 10 * time.Second
	cmd.Dir = s.dir
	cmd.Env = append(environ(),
		"XKMS_PKCS11_MODE=remote",
		"XKMS_PKCS11_TARGET="+strings.TrimPrefix(s.server.URLs["grpc"], "grpcs://"),
		"XKMS_PKCS11_TLS_ENABLED=true",
		"XKMS_PKCS11_TLS_CA="+s.server.CAFile,
		"XKMS_PKCS11_TLS_CERT="+s.server.AdminCert,
		"XKMS_PKCS11_TLS_KEY="+s.server.AdminKey,
		"XKMS_PKCS11_STORAGE_TYPE=remote",
		"XKMS_PKCS11_TOKEN_LABEL=android",
		"XKMS_PKCS11_DEFAULT_BACKEND=software",
		"ANDROID_SO_PIN="+soPIN,
		"ANDROID_PIN="+pin,
	)
	out, err := cmd.CombinedOutput()
	require.NoError(t, ctx.Err(), "%s did not finish:\n%s", name, out)
	return string(out), err
}

// must runs a tool with the right PIN and requires it to succeed.
func (s *signer) must(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := s.run(t, userPIN, name, args...)
	require.NoError(t, err, "%s %s\n%s\nxkmsd log tail:\n%s", name, strings.Join(args, " "), out, s.server.LogTail(20))
	return out
}

// keystore is the argument list that opens the token as a Java key store.
func (s *signer) keystore(args ...string) []string {
	return append([]string{
		"-J-Djava.security.properties=" + s.security,
		"-keystore", "NONE", "-storetype", "PKCS11", "-storepass:env", "ANDROID_PIN",
	}, args...)
}

func (s *signer) listArgs() []string { return append([]string{"-list"}, s.keystore()...) }

func (s *signer) jarsignArgs(in, out string) []string {
	return s.keystore("-sigalg", "SHA256withRSA", "-digestalg", "SHA-256", "-signedjar", out, in, alias)
}

func (s *signer) apksignArgs(in, out string) []string {
	return []string{
		"-Djava.security.properties=" + s.security, "-jar", s.apkJar, "sign",
		"--ks", "NONE", "--ks-type", "PKCS11", "--ks-pass", "env:ANDROID_PIN", "--ks-key-alias", alias,
		"--out", out, in,
	}
}

// archive writes an unsigned zip archive with files.
func archive(t *testing.T, path string, files map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := w.Create(name)
		require.NoError(t, err)
		_, err = f.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
}

// seal seals the server's barrier as its administrator and waits until the
// server reports the finished seal. A sealed server refuses new TLS handshakes,
// so the state is read over the connection that carried the seal request, which
// stays open.
func (s *signer) seal(t *testing.T) {
	t.Helper()
	admin, err := s.server.HTTPClient(s.server.AdminCert, s.server.AdminKey)
	require.NoError(t, err)
	resp, err := admin.Post(s.server.URL+"/v1/barrier/seal", "application/json", nil)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	require.Eventually(t, func() bool {
		state, err := xkmsdtest.ReadBarrierState(ctx, admin, s.server.URL)
		return err == nil && state.Sealed
	}, time.Minute, 250*time.Millisecond, "the server never reported its barrier sealed")
}

// TestAndroidSigning is the acceptance test of SPEC row android-signing. Its
// subtests share one server and one key and run in order; the last one seals
// the server.
func TestAndroidSigning(t *testing.T) {
	s := newSigner(t)
	aab := filepath.Join(s.dir, "app.aab")
	archive(t, aab, map[string]string{"BundleConfig.pb": "config", "base/dex/classes.dex": "dex"})
	apk := filepath.Join(s.dir, "app.apk")
	manifest, err := os.ReadFile(androidManifest)
	require.NoError(t, err)
	archive(t, apk, map[string]string{"AndroidManifest.xml": string(manifest), "classes.dex": "dex"})

	s.must(t, "pkcs11-tool", "--module", s.library, "--init-token", "--slot", "0", "--label", "android", "--so-pin", "env:ANDROID_SO_PIN")
	s.must(t, "pkcs11-tool", "--module", s.library, "--init-pin", "--login", "--so-pin", "env:ANDROID_SO_PIN", "--new-pin", "env:ANDROID_PIN")
	s.must(t, "keytool", append([]string{"-genkeypair"}, s.keystore(
		"-providerName", "SunPKCS11-xkms", "-alias", alias, "-keyalg", "RSA", "-keysize", "3072",
		"-sigalg", "SHA256withRSA", "-dname", "CN=Example App", "-validity", "10000")...)...)

	block, _ := pem.Decode([]byte(s.must(t, "keytool", append([]string{"-exportcert", "-rfc"}, s.keystore("-alias", alias)...)...)))
	require.NotNil(t, block, "keytool exported no certificate")
	sum := sha256.Sum256(block.Bytes)
	fingerprint := hex.EncodeToString(sum[:])

	t.Run("the key is made in go-xkms and cannot leave it", func(t *testing.T) {
		out := s.must(t, "pkcs11-tool", "--module", s.library, "--login", "--pin", "env:ANDROID_PIN", "--list-objects", "--type", "privkey")
		require.Equal(t, 1, strings.Count(out, "Private Key Object"), out)
		require.Contains(t, out, "always sensitive")
		require.Contains(t, out, "never extractable")
		require.Contains(t, out, "local")
	})

	t.Run("keytool lists the key", func(t *testing.T) {
		out := s.must(t, "keytool", s.listArgs()...)
		require.Contains(t, out, alias)
		require.Contains(t, out, "PrivateKeyEntry")
	})

	t.Run("jarsigner signs an App Bundle", func(t *testing.T) {
		signed := filepath.Join(s.dir, "signed.aab")
		s.must(t, "jarsigner", s.jarsignArgs(aab, signed)...)
		require.Contains(t, s.must(t, "jarsigner", "-verify", signed), "jar verified.")
		printed := s.must(t, "keytool", "-printcert", "-jarfile", signed)
		require.Contains(t, strings.ToLower(strings.ReplaceAll(printed, ":", "")), fingerprint)
	})

	t.Run("apksigner signs an APK", func(t *testing.T) {
		signed := filepath.Join(s.dir, "signed.apk")
		s.must(t, "java", s.apksignArgs(apk, signed)...)
		out := s.must(t, "java", "-jar", s.apkJar, "verify", "--verbose", "--print-certs", signed)
		require.Contains(t, out, "Verified using v2 scheme (APK Signature Scheme v2): true")
		require.Contains(t, out, "Verified using v3 scheme (APK Signature Scheme v3): true")
		require.Contains(t, out, fingerprint)
	})

	refused := filepath.Join(s.dir, "refused")
	tools := []struct {
		name string
		tool string
		args []string
	}{
		{"keytool", "keytool", s.listArgs()},
		{"jarsigner", "jarsigner", s.jarsignArgs(aab, refused)},
		{"apksigner", "java", s.apksignArgs(apk, refused)},
	}
	for _, tc := range tools {
		t.Run(tc.name+" refuses a wrong PIN", func(t *testing.T) {
			out, err := s.run(t, wrongPIN, tc.tool, tc.args...)
			require.Error(t, err, out)
			require.Contains(t, out, "pkcs11: login refused")
			require.Contains(t, out, "CKR_PIN_INCORRECT")
			require.NoFileExists(t, refused)
			// The right PIN still works, and resets the failure count
			// that locks the token at three.
			s.must(t, "keytool", s.listArgs()...)
		})
	}

	s.seal(t)
	for _, tc := range tools {
		t.Run(tc.name+" names a sealed server", func(t *testing.T) {
			out, err := s.run(t, userPIN, tc.tool, tc.args...)
			require.Error(t, err, out)
			require.Contains(t, out, "pkcs11: cannot initialize the module")
			require.Contains(t, out, "is its barrier unsealed?")
			require.NoFileExists(t, refused)
		})
	}
}
