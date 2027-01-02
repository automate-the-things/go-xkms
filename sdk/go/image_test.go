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

package xkms_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/image"
	"github.com/jeremyhahn/go-xkms/pkg/signing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Compile-time proof the image aliases are the pkg/image types, and that the
// SDK's CA is the certificate issuer an image signer asks for its
// code-signing certificate.
var (
	_ image.SignerConfig                = xkms.ImageSignerConfig{}
	_ xkms.ImageSignerConfig            = image.SignerConfig{}
	_ image.VerifierConfig[purpose]     = xkms.ImageVerifierConfig[purpose]{}
	_ xkms.ImageVerifierConfig[purpose] = image.VerifierConfig[purpose]{}
	_ *image.Attestation                = (*xkms.ImageAttestation)(nil)
	_ *xkms.ImageAttestation            = (*image.Attestation)(nil)
	_ xkms.ImageTimestamper             = (*xkms.RFC3161Client)(nil)
	_ xkms.ImageCertificateIssuer       = (*xkms.CA)(nil)
	_ xkms.ImageRootStore[purpose]      = rootStore{}
	_ xkms.ImageRevocationSource        = (*xkms.CA)(nil)
	_ *image.SignerRevokedError         = (*xkms.ImageSignerRevokedError)(nil)
	_ image.KMSSigner                   = xkms.ImageKMSSigner(nil)
	_ xkms.ImageKMSSigner               = image.KMSSigner(nil)
)

// purpose stands in for the trust-roots purpose type.
type purpose string

// rootStore serves one fixed set of roots for every purpose.
type rootStore struct {
	roots []*x509.Certificate
}

func (s rootStore) CertificatesByPurpose(purpose) ([]*x509.Certificate, error) {
	return s.roots, nil
}

// revocations is a revocation source that has revoked nothing.
type revocations struct{}

func (revocations) RevokedAt(context.Context, *x509.Certificate) (time.Time, bool, error) {
	return time.Time{}, false, nil
}

func TestImageVerifierIsConstructableFromTheSDK(t *testing.T) {
	registry, err := xkms.NewImageRegistryClient(nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, registry.Close()) })

	cfg := &xkms.ImageVerifierConfig[purpose]{
		Registry: registry,
		Roots:    rootStore{},
		Purpose:  "image-signer",
	}
	verifier, err := xkms.NewImageVerifier(cfg)
	assert.ErrorIs(t, err, xkms.ErrImageRevocationsRequired)
	assert.Nil(t, verifier)

	cfg.Revocations = revocations{}
	verifier, err = xkms.NewImageVerifier(cfg)
	require.NoError(t, err)
	assert.NotNil(t, verifier)
}

func TestImageConstructorsRefuseThroughTheSDK(t *testing.T) {
	verifier, err := xkms.NewImageVerifier[purpose](nil)
	assert.Nil(t, verifier)
	assert.ErrorIs(t, err, xkms.ErrImageRegistryRequired)

	signer, err := xkms.NewImageSigner(nil)
	assert.Nil(t, signer)
	assert.ErrorIs(t, err, xkms.ErrImageSignerRequired)

	reference, err := xkms.ParseImageReference("gcr.io/MyImage:v1")
	assert.Nil(t, reference)
	assert.ErrorIs(t, err, xkms.ErrImageInvalidReference)
}

// tpmKey is an xkms.ImageKMSSigner over a test key, opaque and naming a TPM
// store as a go-xkms backend signer does.
type tpmKey struct{ key crypto.Signer }

func (k tpmKey) Public() crypto.PublicKey { return k.key.Public() }

func (k tpmKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.key.Sign(random, digest, opts)
}

func (k tpmKey) KMSKey() kmsprovenance.Key { return kmsprovenance.New(xkms.StoreTPM2, k) }

// packageRepository is the one repository a packageRegistry serves.
const packageRepository = "plugins/demo"

// packageRegistry is an in-memory OCI distribution registry of
// packageRepository, without the referrers API.
type packageRegistry struct {
	t         *testing.T
	server    *httptest.Server
	mu        sync.Mutex
	manifests map[string][]byte // by tag and by digest
	blobs     map[string][]byte // by digest
}

// newPackageRegistry serves a packageRegistry over TLS and returns it, its
// host:port and a client that trusts it.
func newPackageRegistry(t *testing.T) (*packageRegistry, string, xkms.ImageRegistryClient) {
	t.Helper()
	r := &packageRegistry{t: t, manifests: map[string][]byte{}, blobs: map[string][]byte{}}
	base := "/v2/" + packageRepository
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+base+"/manifests/{reference}", func(w http.ResponseWriter, req *http.Request) {
		r.serve(w, req, r.manifests, req.PathValue("reference"))
	})
	mux.HandleFunc("PUT "+base+"/manifests/{reference}", func(w http.ResponseWriter, req *http.Request) {
		r.store(w, req, r.manifests, req.PathValue("reference"))
	})
	mux.HandleFunc("GET "+base+"/blobs/{digest}", func(w http.ResponseWriter, req *http.Request) {
		r.serve(w, req, r.blobs, req.PathValue("digest"))
	})
	mux.HandleFunc("POST "+base+"/blobs/uploads/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", base+"/blobs/uploads/session")
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("PUT "+base+"/blobs/uploads/session", func(w http.ResponseWriter, req *http.Request) {
		r.store(w, req, r.blobs, req.URL.Query().Get("digest"))
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	r.server = server

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := xkms.NewImageRegistryClient(&xkms.ImageRegistryOptions{RootCAs: roots})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	return r, strings.TrimPrefix(server.URL, "https://"), client
}

// serve answers with the content held under name.
func (r *packageRegistry) serve(w http.ResponseWriter, req *http.Request, held map[string][]byte, name string) {
	r.mu.Lock()
	content, ok := held[name]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	_, err := w.Write(content)
	assert.NoError(r.t, err)
}

// store holds the request body under name and under its digest.
func (r *packageRegistry) store(w http.ResponseWriter, req *http.Request, held map[string][]byte, name string) {
	content, err := io.ReadAll(req.Body)
	assert.NoError(r.t, err)
	r.mu.Lock()
	held[name] = content
	held["sha256:"+sha256Hex(content)] = content
	r.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
}

// pullBlob downloads the blob descriptor declares and requires it to have the
// declared digest and size.
func (r *packageRegistry) pullBlob(t *testing.T, descriptor xkms.ImageDescriptor) []byte {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		r.server.URL+"/v2/"+packageRepository+"/blobs/"+descriptor.Digest, http.NoBody)
	require.NoError(t, err)
	resp, err := r.server.Client().Do(req)
	require.NoError(t, err)
	blob, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, http.StatusOK, resp.StatusCode, "blob %s is served", descriptor.Digest)
	require.Equal(t, descriptor.Digest, "sha256:"+sha256Hex(blob))
	require.Equal(t, descriptor.Size, int64(len(blob)))
	return blob
}

// packageLayer returns a gzip-compressed tar archive holding one file.
func packageLayer(t *testing.T, name, content string) []byte {
	t.Helper()
	var archive bytes.Buffer
	compressor := gzip.NewWriter(&archive)
	writer := tar.NewWriter(compressor)
	require.NoError(t, writer.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}))
	_, err := io.WriteString(writer, content)
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.NoError(t, compressor.Close())
	return archive.Bytes()
}

// requirePackageLayer requires layer to be a gzip-compressed tar archive
// holding one file, name, with content.
func requirePackageLayer(t *testing.T, layer []byte, name, content string) {
	t.Helper()
	decompressor, err := gzip.NewReader(bytes.NewReader(layer))
	require.NoError(t, err)
	reader := tar.NewReader(decompressor)
	header, err := reader.Next()
	require.NoError(t, err)
	require.Equal(t, name, header.Name)
	unpacked, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, content, string(unpacked))
	_, err = reader.Next()
	require.ErrorIs(t, err, io.EOF, "the archive holds one file")
	require.NoError(t, decompressor.Close())
}

// sha256Hex returns the hex SHA-256 digest of content.
func sha256Hex(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:])
}

// newPackageSigner returns a TPM-held key, its code-signing certificate and
// the root that issued it.
func newPackageSigner(t *testing.T) (signer tpmKey, certificate, root *x509.Certificate) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "package test root"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	require.NoError(t, err)
	root, err = x509.ParseCertificate(der)
	require.NoError(t, err)

	der, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "package signer"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, root, key.Public(), rootKey)
	require.NoError(t, err)
	certificate, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	return tpmKey{key: key}, certificate, root
}

// packageLogRecorder is an xkms.ImageLogAppender recording every log name and
// entry it is given.
type packageLogRecorder struct {
	logs    []string
	entries []map[string]any
}

var _ xkms.ImageLogAppender = (*packageLogRecorder)(nil)

func (r *packageLogRecorder) Append(_ context.Context, log string, entry []byte) error {
	var fields map[string]any
	if err := json.Unmarshal(entry, &fields); err != nil {
		return err
	}
	r.logs = append(r.logs, log)
	r.entries = append(r.entries, fields)
	return nil
}

// TestImagePackageSignedAndVerifiedThroughTheSDK proves an SDK consumer signs
// and verifies a package, an OCI artifact manifest, with the image signer and
// verifier, and that the signature is entered once in the image signing log
// under the package's manifest digest.
func TestImagePackageSignedAndVerifiedThroughTheSDK(t *testing.T) {
	registry, host, client := newPackageRegistry(t)
	const file, content = "plugin.txt", "package content"
	config, layer := []byte("{}"), packageLayer(t, file, content)
	configDescriptor := xkms.ImageDescriptor{
		MediaType: image.MediaTypeEmptyJSON,
		Digest:    "sha256:" + sha256Hex(config),
		Size:      int64(len(config)),
	}
	layerDescriptor := xkms.ImageDescriptor{
		MediaType: "application/vnd.example.plugin.layer.v1.tar+gzip",
		Digest:    "sha256:" + sha256Hex(layer),
		Size:      int64(len(layer)),
	}
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     image.MediaTypeOCIManifest,
		"artifactType":  "application/vnd.example.plugin.v1+json",
		"config":        configDescriptor,
		"layers":        []xkms.ImageDescriptor{layerDescriptor},
	})
	require.NoError(t, err)
	registry.mu.Lock()
	registry.blobs[configDescriptor.Digest] = config
	registry.blobs[layerDescriptor.Digest] = layer
	registry.manifests["v1"] = manifest
	registry.manifests["sha256:"+sha256Hex(manifest)] = manifest
	registry.mu.Unlock()
	ref := host + "/" + packageRepository + ":v1"
	registry.pullBlob(t, configDescriptor)
	requirePackageLayer(t, registry.pullBlob(t, layerDescriptor), file, content)

	key, certificate, root := newPackageSigner(t)
	verifier, err := xkms.NewImageVerifier(&xkms.ImageVerifierConfig[purpose]{
		Registry:    client,
		Roots:       rootStore{roots: []*x509.Certificate{root}},
		Purpose:     "image-signer",
		Revocations: revocations{},
	})
	require.NoError(t, err)
	_, err = verifier.VerifyImage(t.Context(), ref)
	require.ErrorIs(t, err, xkms.ErrImageNoAttestation, "an unsigned package is refused")

	log := &packageLogRecorder{}
	signer, err := xkms.NewImageSigner(&xkms.ImageSignerConfig{
		Signer:      key,
		Certificate: certificate,
		Chain:       []*x509.Certificate{root},
		Registry:    client,
		Log:         log,
	})
	require.NoError(t, err)
	signed, err := signer.SignImage(t.Context(), ref, nil)
	require.NoError(t, err)
	assert.Equal(t, "sha256:"+sha256Hex(manifest), signed.Digest)
	require.Equal(t, []string{tlog.LogImageSigning}, log.logs, "one entry, in the image signing log")
	assert.Equal(t, map[string]any{
		"kind":            tlog.KindImageSigned,
		"image_digest":    "sha256:" + sha256Hex(manifest),
		"envelope_sha256": sha256Hex(signed.Envelope),
		"signer":          sha256Hex(certificate.Raw),
	}, log.entries[0], "the entry names the package's manifest digest")

	verified, err := verifier.VerifyImage(t.Context(), ref)
	require.NoError(t, err)
	assert.Equal(t, signed.Digest, verified.Digest)
	assert.True(t, certificate.Equal(verified.Certificate))
	assert.Equal(t, []xkms.ImageStatementSubject{{
		Name:   host + "/" + packageRepository,
		Digest: map[string]string{"sha256": sha256Hex(manifest)},
	}}, verified.Statement.Subject, "the subject is the artifact's manifest")
}

func TestParseImageReference(t *testing.T) {
	reference, err := xkms.ParseImageReference("registry.example.com/team/app:v1")
	require.NoError(t, err)
	assert.Equal(t, "registry.example.com", reference.Registry)
	assert.Equal(t, "team/app", reference.Repository)
	assert.Equal(t, "v1", reference.Tag)
}

// TestImageErrorsAreTheCanonicalSentinels pins identity rather than equality:
// an alias to a copy compiles and never matches under errors.Is.
func TestImageErrorsAreTheCanonicalSentinels(t *testing.T) {
	pairs := []struct {
		name string
		sdk  error
		pkg  error
	}{
		{"invalid reference", xkms.ErrImageInvalidReference, image.ErrInvalidReference},
		{"invalid digest", xkms.ErrImageInvalidDigest, image.ErrInvalidDigest},
		{"digest required", xkms.ErrImageDigestRequired, image.ErrDigestRequired},
		{"signer required", xkms.ErrImageSignerRequired, image.ErrSignerRequired},
		{"certificate required", xkms.ErrImageCertificateRequired, image.ErrCertificateRequired},
		{"registry required", xkms.ErrImageRegistryRequired, image.ErrRegistryRequired},
		{"log required", xkms.ErrImageLogRequired, image.ErrLogRequired},
		{"issuer required", xkms.ErrImageIssuerRequired, image.ErrIssuerRequired},
		{"common name required", xkms.ErrImageCommonNameRequired, image.ErrCommonNameRequired},
		{"key mismatch", xkms.ErrImageKeyMismatch, image.ErrKeyMismatch},
		{"not code signing", xkms.ErrImageNotCodeSigning, image.ErrNotCodeSigning},
		{"certificate not valid", xkms.ErrImageCertificateNotValid, image.ErrCertificateNotValid},
		{"unsupported key", xkms.ErrImageUnsupportedKey, image.ErrUnsupportedKey},
		{"csr failed", xkms.ErrImageCSRFailed, image.ErrCSRFailed},
		{"certificate request failed", xkms.ErrImageCertificateRequestFailed, image.ErrCertificateRequestFailed},
		{"signing failed", xkms.ErrImageSigningFailed, image.ErrSigningFailed},
		{"encoding failed", xkms.ErrImageEncodingFailed, image.ErrEncodingFailed},
		{"registry request", xkms.ErrImageRegistryRequest, image.ErrRegistryRequest},
		{"registry unavailable", xkms.ErrImageRegistryUnavailable, image.ErrRegistryUnavailable},
		{"registry auth", xkms.ErrImageRegistryAuth, image.ErrRegistryAuth},
		{"registry credentials", xkms.ErrImageRegistryCredentials, image.ErrRegistryCredentials},
		{"manifest not found", xkms.ErrImageManifestNotFound, image.ErrManifestNotFound},
		{"invalid manifest", xkms.ErrImageInvalidManifest, image.ErrInvalidManifest},
		{"digest mismatch", xkms.ErrImageDigestMismatch, image.ErrDigestMismatch},
		{"response too large", xkms.ErrImageResponseTooLarge, image.ErrResponseTooLarge},
		{"response read", xkms.ErrImageResponseRead, image.ErrResponseRead},
		{"invalid upload location", xkms.ErrImageInvalidUploadLocation, image.ErrInvalidUploadLocation},
		{"redirect refused", xkms.ErrImageRedirectRefused, image.ErrRedirectRefused},
		{"invalid registry options", xkms.ErrImageInvalidRegistryOptions, image.ErrInvalidRegistryOptions},
		{"subject required", xkms.ErrImageSubjectRequired, image.ErrSubjectRequired},
		{"root store required", xkms.ErrImageRootStoreRequired, image.ErrRootStoreRequired},
		{"root purpose required", xkms.ErrImageRootPurposeRequired, image.ErrRootPurposeRequired},
		{"no trusted roots", xkms.ErrImageNoTrustedRoots, image.ErrNoTrustedRoots},
		{"no attestation", xkms.ErrImageNoAttestation, image.ErrNoAttestation},
		{"no valid attestation", xkms.ErrImageNoValidAttestation, image.ErrNoValidAttestation},
		{"invalid attestation", xkms.ErrImageInvalidAttestation, image.ErrInvalidAttestation},
		{"invalid envelope", xkms.ErrImageInvalidEnvelope, image.ErrInvalidEnvelope},
		{"invalid statement", xkms.ErrImageInvalidStatement, image.ErrInvalidStatement},
		{"subject mismatch", xkms.ErrImageSubjectMismatch, image.ErrSubjectMismatch},
		{"predicate type mismatch", xkms.ErrImagePredicateTypeMismatch, image.ErrPredicateTypeMismatch},
		{"signature invalid", xkms.ErrImageSignatureInvalid, image.ErrSignatureInvalid},
		{"untrusted signer", xkms.ErrImageUntrustedSigner, image.ErrUntrustedSigner},
		{"revocations required", xkms.ErrImageRevocationsRequired, image.ErrRevocationsRequired},
		{"signer revoked", xkms.ErrImageSignerRevoked, image.ErrSignerRevoked},
		{"timestamp url invalid", xkms.ErrImageTimestampURLInvalid, image.ErrTimestampURLInvalid},
		{"timestamp data required", xkms.ErrImageTimestampDataRequired, image.ErrTimestampDataRequired},
		{"timestamp failed", xkms.ErrImageTimestampFailed, image.ErrTimestampFailed},
		{"timestamp rejected", xkms.ErrImageTimestampRejected, image.ErrTimestampRejected},
		{"invalid timestamp", xkms.ErrImageInvalidTimestamp, image.ErrInvalidTimestamp},
		{"timestamp mismatch", xkms.ErrImageTimestampMismatch, image.ErrTimestampMismatch},
		{"timestamp signature invalid", xkms.ErrImageTimestampSignatureInvalid, image.ErrTimestampSignatureInvalid},
		{"timestamp untrusted", xkms.ErrImageTimestampUntrusted, image.ErrTimestampUntrusted},
		{"timestamp extended key usage", xkms.ErrImageTimestampExtKeyUsage, image.ErrTimestampExtKeyUsage},
		{"timestamp roots required", xkms.ErrImageTimestampRootsRequired, image.ErrTimestampRootsRequired},
		{"timestamp required", xkms.ErrImageTimestampRequired, image.ErrTimestampRequired},
		{"unsupported algorithm", xkms.ErrImageUnsupportedAlgorithm, image.ErrUnsupportedAlgorithm},
		{"signing public key required", xkms.ErrSigningPublicKeyRequired, signing.ErrPublicKeyRequired},
		{"signing signature required", xkms.ErrSigningSignatureRequired, signing.ErrSignatureRequired},
		{"signing unsupported key type", xkms.ErrSigningUnsupportedKeyType, signing.ErrUnsupportedKeyType},
		{"signing invalid hash function", xkms.ErrSigningInvalidHashFunction, signing.ErrInvalidHashFunction},
		{"signing verification failed", xkms.ErrSigningVerificationFailed, signing.ErrVerificationFailed},
	}

	for _, pair := range pairs {
		t.Run(pair.name, func(t *testing.T) {
			assert.Same(t, pair.pkg, pair.sdk, "the SDK re-exports a copy rather than the sentinel")
		})
	}
}

func TestVerifySignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("manifest"))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)

	assert.NoError(t, xkms.VerifySignature(&key.PublicKey, crypto.SHA256, digest[:], signature))
}

func TestVerifySignature_Errors(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("manifest"))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	other := sha256.Sum256([]byte("another manifest"))

	tests := []struct {
		name      string
		publicKey crypto.PublicKey
		hash      crypto.Hash
		digest    []byte
		signature []byte
		want      error
	}{
		{"no public key", nil, crypto.SHA256, digest[:], signature, xkms.ErrSigningPublicKeyRequired},
		{"ecdsa key", &ecKey.PublicKey, crypto.SHA256, digest[:], signature, xkms.ErrSigningUnsupportedKeyType},
		{"sha1", &key.PublicKey, crypto.SHA1, digest[:20], signature, xkms.ErrSigningInvalidHashFunction},
		{"no signature", &key.PublicKey, crypto.SHA256, digest[:], nil, xkms.ErrSigningSignatureRequired},
		{"other digest", &key.PublicKey, crypto.SHA256, other[:], signature, xkms.ErrSigningVerificationFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorIs(t, xkms.VerifySignature(tt.publicKey, tt.hash, tt.digest, tt.signature), tt.want)
		})
	}
}
