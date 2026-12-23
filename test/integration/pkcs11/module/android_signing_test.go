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

//go:build integration && pkcs11 && pkcs11_tool
// +build integration,pkcs11,pkcs11_tool

// Package module signs Android release artefacts with a key that never leaves
// the module, the path docs/pkcs11-provider-module/android-signing.md walks
// an operator through.
//
// Java's SunPKCS11 provider loads the module in remote mode, the mode the
// Makefile target runs it in beside a running xkms server. keytool creates
// the RSA key pair and its self-signed certificate in the token and lists
// them; jarsigner signs an App Bundle and apksigner an APK. Each signature is
// checked by the tool's own verifier, and the signer certificate the verifier
// reports must be the one the token holds, so a pass cannot come from some
// other key.
//
// The PIN reaches every Java tool through an environment variable
// (-storepass:env, --ks-pass env:), never through its arguments; each test
// asserts so on the command lines it ran.
//
// Run through `make integration-test-pkcs11-android-signing`.
//
// Build tags: integration,pkcs11,pkcs11_tool
package module

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// androidPINEnv is the variable every Java tool reads the token PIN from.
const androidPINEnv = "XKMS_ANDROID_SIGNING_PIN"

// androidSunPKCS11Config is the runbook's SunPKCS11 configuration. The
// module defaults every key usage attribute to false, so the generate
// template names the ones a signing key needs, and keeps the private key
// sensitive and unextractable.
const androidSunPKCS11Config = `name = xkms
library = %s
slot = %s
attributes(generate, CKO_PRIVATE_KEY, CKK_RSA) = {
  CKA_TOKEN = true
  CKA_PRIVATE = true
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
  CKA_SIGN = true
}
attributes(generate, CKO_PUBLIC_KEY, CKK_RSA) = {
  CKA_TOKEN = true
  CKA_VERIFY = true
}
`

// androidSigner is one token key pair and certificate, created by keytool,
// and the SunPKCS11 configuration that reaches it.
type androidSigner struct {
	p11       *PKCS11ToolTestConfig
	sunConfig string
	alias     string
	dir       string
	// commands records every Java tool invocation, so a test can check no
	// argument carried the PIN.
	commands [][]string
}

// requireAndroidTools fails when a tool the runbook relies on is missing:
// the devcontainer image must install a JDK and apksigner.
func requireAndroidTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"keytool", "jarsigner", "apksigner"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is not on PATH: %v; the devcontainer image must install "+
				"default-jdk-headless and apksigner", tool, err)
		}
	}
}

// newAndroidSigner writes a SunPKCS11 configuration for the module's first
// slot and creates a fresh RSA key pair with its certificate through keytool.
func newAndroidSigner(t *testing.T, aliasPrefix string) *androidSigner {
	t.Helper()
	requireFilePersistence(t)
	requireTool(t)
	requireAndroidTools(t)

	p11 := NewPKCS11ToolTestConfig(t)
	requireModule(t, p11.ModulePath)
	SetupInitializedModule(t)

	modulePath, err := filepath.Abs(p11.ModulePath)
	require.NoError(t, err)

	dir := t.TempDir()
	sunConfig := filepath.Join(dir, "xkms-pkcs11.cfg")
	require.NoError(t, os.WriteFile(sunConfig, []byte(fmt.Sprintf(androidSunPKCS11Config,
		modulePath, p11.SlotID)), 0o600))

	s := &androidSigner{
		p11:       p11,
		sunConfig: sunConfig,
		alias:     fmt.Sprintf("%s-%d", aliasPrefix, time.Now().UnixNano()),
		dir:       dir,
	}
	s.mustRun(t, "keytool", s.keystoreArgs("-genkeypair",
		"-alias", s.alias,
		"-keyalg", "RSA", "-keysize", "3072",
		"-sigalg", "SHA256withRSA",
		"-validity", "9125",
		"-dname", "CN=go-xkms android signing test, O=go-xkms")...)
	return s
}

// storeOptions are the keytool and jarsigner options that open the token
// through SunPKCS11; the PIN comes from androidPINEnv.
func (s *androidSigner) storeOptions() []string {
	return []string{
		"-keystore", "NONE", "-storetype", "PKCS11",
		"-addprovider", "SunPKCS11", "-providerArg", s.sunConfig,
		"-storepass:env", androidPINEnv,
	}
}

// keystoreArgs is a keytool verb with storeOptions and the verb's own
// arguments.
func (s *androidSigner) keystoreArgs(verb string, rest ...string) []string {
	return append(append([]string{verb}, s.storeOptions()...), rest...)
}

// run executes a Java tool with the PIN in its environment only.
func (s *androidSigner) run(t *testing.T, pin, name string, args ...string) (string, error) {
	t.Helper()
	s.commands = append(s.commands, append([]string{name}, args...))
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), androidPINEnv+"="+pin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// mustRun runs a Java tool with the token's PIN and fails on a non-zero exit.
func (s *androidSigner) mustRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := s.run(t, s.p11.PIN, name, args...)
	require.NoErrorf(t, err, "%s %s failed:\n%s", name, strings.Join(args, " "), out)
	return out
}

// requireNoPINInArguments checks that no Java tool was handed the PIN as an
// argument.
func (s *androidSigner) requireNoPINInArguments(t *testing.T) {
	t.Helper()
	require.NotEmpty(t, s.commands)
	for _, c := range s.commands {
		for _, arg := range c {
			require.NotContainsf(t, arg, s.p11.PIN, "%s was given the PIN as an argument", c[0])
		}
	}
}

// tokenCertificate exports the certificate keytool stored beside the key.
func (s *androidSigner) tokenCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	out := s.mustRun(t, "keytool", s.keystoreArgs("-exportcert", "-rfc", "-alias", s.alias)...)
	certs := pemCertificates(t, out)
	require.Len(t, certs, 1, "keytool -exportcert must print exactly the token certificate:\n%s", out)
	return certs[0]
}

// pemCertificates parses every PEM certificate block in out.
func pemCertificates(t *testing.T, out string) []*x509.Certificate {
	t.Helper()
	var certs []*x509.Certificate
	rest := []byte(out)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return certs
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		certs = append(certs, cert)
	}
}

// writeZip writes a zip archive of the named entries.
func writeZip(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"AndroidManifest.xml", "BundleConfig.pb",
		"base/manifest/AndroidManifest.xml", "base/dex/classes.dex", "classes.dex"} {
		data, ok := entries[name]
		if !ok {
			continue
		}
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
}

// TestAndroidSigning_KeytoolGeneratesAndLists creates the signing key and
// its certificate through SunPKCS11 and requires keytool -list to show the
// pair as one private key entry, the key to be sensitive and never
// extractable, and the certificate to hold the key's RSA public half.
func TestAndroidSigning_KeytoolGeneratesAndLists(t *testing.T) {
	s := newAndroidSigner(t, "android-list")

	out := s.mustRun(t, "keytool", s.keystoreArgs("-list", "-alias", s.alias)...)
	require.Contains(t, out, "PrivateKeyEntry",
		"keytool must see the key and its certificate as one private key entry:\n%s", out)

	cert := s.tokenCertificate(t)
	require.Equal(t, x509.RSA, cert.PublicKeyAlgorithm)
	require.Equal(t, "go-xkms android signing test", cert.Subject.CommonName)
	require.NoError(t, cert.CheckSignatureFrom(cert),
		"the self-signed certificate must verify under its own key, which signed it in the token")

	// SunPKCS11 labels only the certificate; the key carries the alias as
	// its CKA_ID.
	objects, stderr, err := runPKCS11ToolCommand(t, s.p11,
		"--login", "--pin", s.p11.PIN, "--slot", s.p11.SlotID,
		"--list-objects", "--type", "privkey", "--id", hex.EncodeToString([]byte(s.alias)))
	require.NoErrorf(t, err, "listing the private key failed: %s", stderr)
	require.Contains(t, objects, "Private Key Object", "the key keytool made must be a token object")
	require.Contains(t, objects, "sign", "the stored key must keep CKA_SIGN:\n%s", objects)
	require.Contains(t, objects, "sensitive", "the signing key must be CKA_SENSITIVE:\n%s", objects)
	require.Contains(t, objects, "never extractable", "the signing key must never have been extractable:\n%s", objects)

	s.requireNoPINInArguments(t)
}

// TestAndroidSigning_JarsignerSignsAppBundle signs an App Bundle with
// jarsigner through the token and requires jarsigner -verify to accept it
// under the token's certificate.
func TestAndroidSigning_JarsignerSignsAppBundle(t *testing.T) {
	s := newAndroidSigner(t, "android-aab")

	unsigned := filepath.Join(s.dir, "app-release.aab")
	signed := filepath.Join(s.dir, "app-release-signed.aab")
	writeZip(t, unsigned, map[string][]byte{
		"BundleConfig.pb":                   []byte("bundle config"),
		"base/manifest/AndroidManifest.xml": []byte("manifest"),
		"base/dex/classes.dex":              []byte("dex"),
	})

	s.mustRun(t, "jarsigner", append(s.storeOptions(), "-sigalg", "SHA256withRSA",
		"-digestalg", "SHA-256", "-signedjar", signed, unsigned, s.alias)...)

	verify, err := s.run(t, "", "jarsigner", "-verify", "-verbose", signed)
	require.NoErrorf(t, err, "jarsigner -verify refused the bundle:\n%s", verify)
	require.Contains(t, verify, "jar verified.", "jarsigner -verify must accept the bundle:\n%s", verify)

	printed, err := s.run(t, "", "keytool", "-printcert", "-rfc", "-jarfile", signed)
	require.NoErrorf(t, err, "keytool -printcert -jarfile failed:\n%s", printed)
	signers := pemCertificates(t, printed)
	require.Len(t, signers, 1, "the bundle must carry exactly one signer:\n%s", printed)
	require.True(t, signers[0].Equal(s.tokenCertificate(t)),
		"the bundle's signer must be the token's certificate")

	s.requireNoPINInArguments(t)
}

// TestAndroidSigning_ApksignerSignsAPK signs an APK with APK Signature
// Scheme v2 and v3 through the token and requires apksigner verify to accept
// it with the token certificate's digest.
func TestAndroidSigning_ApksignerSignsAPK(t *testing.T) {
	s := newAndroidSigner(t, "android-apk")

	unsigned := filepath.Join(s.dir, "app-release-unsigned.apk")
	signed := filepath.Join(s.dir, "app-release.apk")
	writeZip(t, unsigned, map[string][]byte{
		"AndroidManifest.xml": []byte("manifest"),
		"classes.dex":         []byte("dex"),
	})

	s.mustRun(t, "apksigner", "sign",
		"--ks", "NONE", "--ks-type", "PKCS11",
		"--provider-class", "sun.security.pkcs11.SunPKCS11",
		"--provider-arg", s.sunConfig,
		"--ks-pass", "env:"+androidPINEnv,
		"--ks-key-alias", s.alias,
		"--min-sdk-version", "24",
		"--out", signed, unsigned)

	verify, err := s.run(t, "", "apksigner", "verify", "--verbose", "--print-certs",
		"--min-sdk-version", "24", signed)
	require.NoErrorf(t, err, "apksigner verify refused the APK:\n%s", verify)
	require.Contains(t, verify, "Verified using v2 scheme (APK Signature Scheme v2): true", verify)
	require.Contains(t, verify, "Verified using v3 scheme (APK Signature Scheme v3): true", verify)

	digest := sha256.Sum256(s.tokenCertificate(t).Raw)
	require.Contains(t, verify, "certificate SHA-256 digest: "+hex.EncodeToString(digest[:]),
		"the APK's signer must be the token's certificate:\n%s", verify)

	s.requireNoPINInArguments(t)
}

// TestAndroidSigning_WrongPINFails requires a wrong PIN to stop keytool at
// the token login with CKR_PIN_INCORRECT, and the right PIN to work again
// straight after, so the one wrong attempt never locks the shared token.
func TestAndroidSigning_WrongPINFails(t *testing.T) {
	s := newAndroidSigner(t, "android-pin")

	wrong := s.p11.PIN + "0"
	out, err := s.run(t, wrong, "keytool", s.keystoreArgs("-list", "-v", "-alias", s.alias)...)
	require.Errorf(t, err, "keytool must refuse a wrong PIN:\n%s", out)
	require.Contains(t, out, "CKR_PIN_INCORRECT",
		"a wrong PIN must be reported as one, not as a generic load failure:\n%s", out)
	require.NotContains(t, out, "PrivateKeyEntry", "nothing may be listed under a wrong PIN")

	out = s.mustRun(t, "keytool", s.keystoreArgs("-list", "-alias", s.alias)...)
	require.Contains(t, out, "PrivateKeyEntry", "the right PIN must work after one wrong attempt:\n%s", out)

	s.requireNoPINInArguments(t)
	for _, c := range s.commands {
		for _, arg := range c {
			require.NotContains(t, arg, wrong, "%s was given the wrong PIN as an argument", c[0])
		}
	}
}
