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

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// saveChainRecorder keeps the chain the command sends.
type saveChainRecorder struct {
	mockCertRunClient
	calls int
	chain []string
}

func (r *saveChainRecorder) SaveCertificateChain(_ context.Context, req *client.SaveCertificateChainRequest) error {
	r.calls++
	r.chain = req.ChainPEM
	return nil
}

// runSaveChain runs "cert save-chain key-1 files..." and returns what reached
// the service, the exit code (-1 when the command did not exit), stdout and
// stderr.
func runSaveChain(t *testing.T, files ...string) (rec *saveChainRecorder, code int, stdout, stderr string) {
	t.Helper()
	rec = &saveChainRecorder{}
	withGlobalConfig(t, &Config{
		OutputFormat:  "text",
		Backend:       "software",
		ClientFactory: func(*Config) (client.Client, error) { return rec, nil },
	})
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() {
			code = captureExit(t, func() {
				certSaveChainCmd.Run(certSaveChainCmd, append([]string{"key-1"}, files...))
			})
		})
	})
	return rec, code, stdout, stderr
}

// writeChainFile writes the concatenated parts to a file called name.
func writeChainFile(t *testing.T, name string, parts ...[]byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, bytes.Join(parts, nil), 0600))
	return p
}

// chainSubjects returns the common name of each entry, and fails when an
// entry holds anything but one certificate.
func chainSubjects(t *testing.T, chain []string) []string {
	t.Helper()
	names := make([]string, 0, len(chain))
	for i, entry := range chain {
		block, rest := pem.Decode([]byte(entry))
		require.NotNil(t, block, "entry %d", i)
		assert.Empty(t, rest, "entry %d holds more than one certificate", i)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err, "entry %d", i)
		names = append(names, cert.Subject.CommonName)
	}
	return names
}

func TestCertSaveChainCmd_StoresEveryCertificate(t *testing.T) {
	leaf := makeSelfSignedCert(t, "leaf")
	intermediate := makeSelfSignedCert(t, "intermediate")
	root := makeSelfSignedCert(t, "root")

	for name, tc := range map[string]struct {
		files []string
		want  []string
		count string
	}{
		"one bundle": {
			files: []string{writeChainFile(t, "bundle.pem", leaf, intermediate, root)},
			want:  []string{"leaf", "intermediate", "root"},
			count: "(3 certificates)",
		},
		"a single file and a bundle": {
			files: []string{
				writeChainFile(t, "leaf.pem", leaf),
				writeChainFile(t, "cas.pem", intermediate, root),
			},
			want:  []string{"leaf", "intermediate", "root"},
			count: "(3 certificates)",
		},
		"comments before the blocks and blank lines after them": {
			files: []string{writeChainFile(t, "commented.pem",
				[]byte("subject=leaf\n"), leaf, []byte("\nsubject=root\n"), root, []byte("\n \t\r\n"))},
			want:  []string{"leaf", "root"},
			count: "(2 certificates)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			rec, code, stdout, stderr := runSaveChain(t, tc.files...)
			require.Equal(t, -1, code, stderr)
			assert.Equal(t, tc.want, chainSubjects(t, rec.chain))
			assert.Contains(t, stdout, tc.count)
		})
	}
}

// A file the command cannot read whole is refused by name, and nothing is
// sent: a chain stored without one of its certificates looks complete.
func TestCertSaveChainCmd_RefusesWhatItCannotStore(t *testing.T) {
	leaf := makeSelfSignedCert(t, "leaf")
	root := makeSelfSignedCert(t, "root")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	notDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})
	badBase64 := []byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")
	badBegin := bytes.Replace(root, []byte("-----BEGIN"), []byte("----BEGIN"), 1)

	for name, parts := range map[string][][]byte{
		"empty file":                         {},
		"private key after the certificate":  {leaf, keyPEM},
		"private key before the certificate": {keyPEM, leaf},
		"trailing garbage":                   {leaf, []byte("garbage\n")},
		"truncated last certificate":         {leaf, root[:len(root)/2]},
		"second block does not parse":        {leaf, notDER},
		"damaged block between two good":     {leaf, badBase64, root},
		"damaged BEGIN line between two":     {leaf, badBegin, root},
	} {
		t.Run(name, func(t *testing.T) {
			good := writeChainFile(t, "good.pem", leaf)
			bad := writeChainFile(t, "bad.pem", parts...)
			rec, code, stdout, stderr := runSaveChain(t, good, bad)
			assert.Equal(t, 1, code)
			assert.Contains(t, stderr, bad, "the error names the file")
			assert.NotContains(t, stderr, good)
			assert.Zero(t, rec.calls, "nothing is sent")
			assert.NotContains(t, stdout, "Successfully")
		})
	}
}
