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
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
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

// sClientText is what openssl s_client -showcerts writes before each block.
const sClientText = ` 1 s:C = US, O = Example Trust Services, CN = Example Intermediate CA
   i:C = US, O = Example Trust Services, CN = Example Root CA
   a:PKEY: id-ecPublicKey, 256 (bit); sigalg: ecdsa-with-SHA256
   v:NotBefore: Jan  1 00:00:00 2026 GMT; NotAfter: Jan  1 00:00:00 2036 GMT
`

// x509Text is the form of what openssl x509 -text writes before a block.
const x509Text = `Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            4a:5b:6c:7d:8e:9f:01:12:23:34:45:56:67:78:89:9a:ab:bc:cd:de
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = US, O = Example Trust Services, CN = Example Root CA
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:4a:5b:6c:7d:8e:9f:01:12:23:34:45:56:67:78:
                    89:9a:ab:bc:cd:de:ef:f0:01:12:23:34:45:56:67
                ASN1 OID: prime256v1
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
            X509v3 CRL Distribution Points:
                Full Name:
                  URI:http://crl.example.com/intermediate/certificates/root.crl
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:45:02:21:00:4a:5b:6c:7d:8e:9f:01:12:23:34:45:56:67:
        78:89:9a:ab:bc:cd:de:ef:f0:01:12:23:34:45:56:67:78:89
`

func TestCertSaveChainCmd_StoresEveryCertificate(t *testing.T) {
	leaf := makeSelfSignedCert(t, "leaf")
	intermediate := makeSelfSignedCert(t, "intermediate")
	root := makeSelfSignedCert(t, "root")
	markerComment := []byte("# Copy from -----BEGIN CERTIFICATE----- onward\n" +
		"# and stop after -----END CERTIFICATE----- at the latest\n")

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
		"a comment before the first certificate names the markers": {
			files: []string{writeChainFile(t, "marker-first.pem", markerComment, leaf, root)},
			want:  []string{"leaf", "root"},
			count: "(2 certificates)",
		},
		"a comment between two certificates names the markers": {
			files: []string{writeChainFile(t, "marker-between.pem", leaf, markerComment, root)},
			want:  []string{"leaf", "root"},
			count: "(2 certificates)",
		},
		"a bare fingerprint before a certificate": {
			files: []string{writeChainFile(t, "fingerprint.pem",
				leaf, bytes.Repeat([]byte("0a"), 32), []byte("\n"), root)},
			want:  []string{"leaf", "root"},
			count: "(2 certificates)",
		},
		"CRLF line ends": {
			files: []string{writeChainFile(t, "crlf.pem",
				bytes.ReplaceAll(bytes.Join([][]byte{leaf, intermediate, root}, nil), []byte("\n"), []byte("\r\n")))},
			want:  []string{"leaf", "intermediate", "root"},
			count: "(3 certificates)",
		},
		"no newline at the end of the file": {
			files: []string{writeChainFile(t, "no-newline.pem", leaf, bytes.TrimRight(root, "\n"))},
			want:  []string{"leaf", "root"},
			count: "(2 certificates)",
		},
		"spaces after the boundary lines": {
			files: []string{writeChainFile(t, "spaces.pem",
				bytes.ReplaceAll(bytes.Join([][]byte{leaf, root}, nil), []byte("-----\n"), []byte("----- \t \n")))},
			want:  []string{"leaf", "root"},
			count: "(2 certificates)",
		},
		"the text of openssl s_client -showcerts": {
			files: []string{writeChainFile(t, "showcerts.pem",
				[]byte("CONNECTED(00000003)\n---\nCertificate chain\n"+sClientText), leaf,
				[]byte(sClientText), intermediate, []byte(sClientText), root)},
			want:  []string{"leaf", "intermediate", "root"},
			count: "(3 certificates)",
		},
		"the text of openssl x509 -text": {
			files: []string{writeChainFile(t, "text.pem", []byte(x509Text), leaf, []byte(x509Text), root)},
			want:  []string{"leaf", "root"},
			count: "(2 certificates)",
		},
		"several bare digests before a certificate": {
			files: []string{writeChainFile(t, "digests.pem", leaf,
				[]byte(strings.Repeat("0a", 32)+"\n"+strings.Repeat("0B", 32)+"\n"+strings.Repeat("0c", 64)+"\n"+
					strings.Repeat("Zx", 43)+"==\n"+strings.Repeat("Zy", 43)+"==\n"), root)},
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

	middle := makeSelfSignedCert(t, "intermediate")
	shortDashes := bytes.ReplaceAll(middle, []byte("\n-----END"), []byte("\n----END"))
	shortDashes = bytes.Replace(shortDashes, []byte("-----BEGIN"), []byte("----BEGIN"), 1)
	longDashes := bytes.ReplaceAll(middle, []byte("-----"), []byte("------"))
	noBoundaries := bytes.Replace(middle, []byte("-----BEGIN CERTIFICATE-----\n"), nil, 1)
	noBoundaries = bytes.Replace(noBoundaries, []byte("-----END CERTIFICATE-----\n"), nil, 1)
	require.NotContains(t, string(noBoundaries), "-----")

	middleBlock, _ := pem.Decode(middle)
	require.NotNil(t, middleBlock)
	middleData := base64.StdEncoding.EncodeToString(middleBlock.Bytes)
	wideLines := []byte(middleData[:76] + "\n" + middleData[76:152] + "\n" + middleData[152:] + "\n")
	blankLines := bytes.ReplaceAll(noBoundaries, []byte("\n"), []byte("\n\n"))
	oneLine := append(bytes.ReplaceAll(middle, []byte("\n"), []byte(" ")), '\n')
	loneCR := append(bytes.ReplaceAll(middle, []byte("\n"), []byte("\r")), '\n')
	commentedOut := append([]byte("#"), bytes.ReplaceAll(bytes.TrimSpace(middle), []byte("\n"), []byte("\n#"))...)
	commentedOut = append(commentedOut, '\n')
	rawDER := append(bytes.Clone(middleBlock.Bytes), '\n')

	for name, parts := range map[string][][]byte{
		"empty file":                         {},
		"private key after the certificate":  {leaf, keyPEM},
		"private key before the certificate": {keyPEM, leaf},
		"trailing garbage":                   {leaf, []byte("garbage\n")},
		"truncated last certificate":         {leaf, root[:len(root)/2]},
		"second block does not parse":        {leaf, notDER},
		"damaged block between two good":     {leaf, badBase64, root},
		"damaged BEGIN line between two":     {leaf, badBegin, root},
		"both lines one dash short":          {leaf, shortDashes, root},
		"both lines one dash long":           {leaf, longDashes, root},
		"both lines removed":                 {leaf, noBoundaries, root},
		"both lines removed, first in file":  {noBoundaries, root},
		"data lines of 76 characters":        {leaf, wideLines, root},
		"data on one line":                   {leaf, []byte(middleData + "\n"), root},
		"blank lines between the data lines": {leaf, blankLines, root},
		"whole block on one line":            {leaf, oneLine, root},
		"block with CR line ends":            {leaf, loneCR, root},
		"block commented out":                {leaf, commentedOut, root},
		"DER certificate between two blocks": {leaf, rawDER, root},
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
