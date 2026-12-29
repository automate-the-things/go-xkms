package image

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/stretchr/testify/require"
)

// tlogRecorder is a tlog.Appender recording every (log, entry) pair.
type tlogRecorder struct {
	logs    []string
	entries []map[string]any
}

func (r *tlogRecorder) Append(_ context.Context, log string, entry []byte) error {
	var m map[string]any
	if err := json.Unmarshal(entry, &m); err != nil {
		return err
	}
	r.logs = append(r.logs, log)
	r.entries = append(r.entries, m)
	return nil
}

func tlogSigner(t *testing.T, f *signerFixture, rec tlog.Appender) (*Signer, *x509.Certificate) {
	t.Helper()
	key := newECDSAKey(t)
	cert := f.pki.codeSigning(t, key.Public())
	signer, err := NewSigner(&SignerConfig{
		Signer:      kms(key),
		Certificate: cert,
		Chain:       []*x509.Certificate{f.pki.certificate},
		Registry:    f.client,
		Log:         rec,
	})
	require.NoError(t, err)
	return signer, cert
}

func TestSignImage_AppendsImageSigned(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	rec := &tlogRecorder{}
	signer, cert := tlogSigner(t, f, rec)

	result, err := signer.SignImage(t.Context(), f.ref, nil)
	require.NoError(t, err)

	require.Equal(t, []string{tlog.LogImageSigning}, rec.logs)
	env := sha256.Sum256(result.Envelope)
	der := sha256.Sum256(cert.Raw)
	require.Equal(t, map[string]any{
		"kind":            tlog.KindImageSigned,
		"image_digest":    result.Digest,
		"envelope_sha256": hex.EncodeToString(env[:]),
		"signer":          hex.EncodeToString(der[:]),
	}, rec.entries[0])
}

func TestSignImage_FailedSignatureAppendsNothing(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	rec := &tlogRecorder{}
	signer, _ := tlogSigner(t, f, rec)
	f.registry.unavailable.Store(100)

	_, err := signer.SignImage(t.Context(), f.ref, nil)
	require.ErrorIs(t, err, ErrRegistryUnavailable)
	require.Empty(t, rec.logs)
}

// countingSigner counts the signatures its key makes.
type countingSigner struct {
	crypto.Signer
	signatures int
}

func (c *countingSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.signatures++
	return c.Signer.Sign(random, digest, opts)
}

// countingTimestamper counts the timestamps asked of it.
type countingTimestamper struct{ timestamps int }

func (c *countingTimestamper) Timestamp(context.Context, []byte) ([]byte, error) {
	c.timestamps++
	return []byte("timestamp"), nil
}

// TestSignImage_SHA512DigestRefusedBeforeSigning checks that an image pinned
// by a digest no attestation tag can be made from is refused before the key
// signs, the TSA stamps or the log receives an entry for a signature that
// could never be pushed.
func TestSignImage_SHA512DigestRefusedBeforeSigning(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	body := []byte(`{"schemaVersion":2,"mediaType":"` + MediaTypeOCIManifest + `"}`)
	sum := sha512.Sum512(body)
	digest := "sha512:" + hex.EncodeToString(sum[:])
	f.registry.storeRaw("team/app", digest, MediaTypeOCIManifest, body)

	key := &countingSigner{Signer: newECDSAKey(t)}
	timestamper := &countingTimestamper{}
	rec := &tlogRecorder{}
	signer, err := NewSigner(&SignerConfig{
		Signer:      kms(key),
		Certificate: f.pki.codeSigning(t, key.Public()),
		Registry:    f.client,
		Timestamper: timestamper,
		Log:         rec,
	})
	require.NoError(t, err)

	result, err := signer.SignImage(t.Context(), f.registry.host()+"/team/app@"+digest, nil)
	require.ErrorIs(t, err, ErrInvalidDigest)
	require.Nil(t, result)
	require.Zero(t, key.signatures, "the key signs nothing")
	require.Zero(t, timestamper.timestamps, "nothing is timestamped")
	require.Empty(t, rec.logs, "nothing is logged")
}

// TestNewSigner_RefusesMissingLog checks that a signer configured with no
// transparency log is refused by both constructors, and that
// NewRepositorySigner refuses it before the repository's key is asked for.
func TestNewSigner_RefusesMissingLog(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	key := kms(newECDSAKey(t))
	cert := f.pki.codeSigning(t, key.Public())

	signer, err := NewSigner(&SignerConfig{Signer: key, Certificate: cert, Registry: f.client})
	require.ErrorIs(t, err, ErrLogRequired)
	require.Nil(t, signer)

	signer, err = NewRepositorySigner(t.Context(), &fakeRepositorySigners{}, "acme/app", &SignerConfig{Signer: key, Certificate: cert, Registry: f.client})
	require.ErrorIs(t, err, ErrLogRequired, "a signer the caller sets still needs a log")
	require.Nil(t, signer)

	source := &fakeRepositorySigners{signers: map[string]crypto.Signer{"acme/app": key}}
	signer, err = NewRepositorySigner(t.Context(), source, "acme/app", &SignerConfig{Certificate: cert, Registry: f.client})
	require.ErrorIs(t, err, ErrLogRequired, "the repository's key does not sign without a log")
	require.Nil(t, signer)
	require.Empty(t, source.asked, "the repository's key is not asked for")

	signer, err = NewRepositorySigner(t.Context(), source, "acme/app", &SignerConfig{Certificate: cert, Registry: f.client, Log: &tlogRecorder{}})
	require.NoError(t, err, "the same configuration with a log is accepted")
	require.NotNil(t, signer)
}

// pushWatchingTlog records, at the moment of each append, what the
// registry holds, so a test sees whether the attestation was already
// published when its image-signed entry was logged.
type pushWatchingTlog struct {
	registry  *testRegistry
	appended  int
	manifests int
	uploads   int
	referring int
}

func (w *pushWatchingTlog) Append(context.Context, string, []byte) error {
	w.registry.mu.Lock()
	defer w.registry.mu.Unlock()
	w.appended++
	w.manifests, w.uploads, w.referring = len(w.registry.manifests), w.registry.uploads, len(w.registry.referring)
	return nil
}

// TestSignImage_LoggedBeforePush checks that the image-signed entry is in
// the log before the attestation reaches the registry: at the append, the
// registry holds only what it held before SignImage, and afterwards it holds
// the pushed attestation.
func TestSignImage_LoggedBeforePush(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	watch := &pushWatchingTlog{registry: f.registry}
	signer, _ := tlogSigner(t, f, watch)
	f.registry.mu.Lock()
	manifests, uploads := len(f.registry.manifests), f.registry.uploads
	f.registry.mu.Unlock()

	_, err := signer.SignImage(t.Context(), f.ref, nil)
	require.NoError(t, err)

	require.Equal(t, 1, watch.appended, "one image-signed entry per signature")
	require.Equal(t, manifests, watch.manifests, "no attestation manifest or cosign tag before the append")
	require.Equal(t, uploads, watch.uploads, "no attestation blob before the append")
	require.Zero(t, watch.referring, "no referrer before the append")
	f.registry.mu.Lock()
	defer f.registry.mu.Unlock()
	require.Greater(t, len(f.registry.manifests), manifests, "the attestation is pushed after the append")
	require.Greater(t, f.registry.uploads, uploads, "the attestation blob is uploaded after the append")
	require.NotZero(t, len(f.registry.referring), "the referrer is published after the append")
}

type failingTlog struct{}

func (failingTlog) Append(context.Context, string, []byte) error { return context.DeadlineExceeded }

func TestSignImage_AppendFailureIsAppendError(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	signer, _ := tlogSigner(t, f, failingTlog{})

	result, err := signer.SignImage(t.Context(), f.ref, nil)
	var ae *tlog.AppendError
	require.ErrorAs(t, err, &ae)
	require.Equal(t, tlog.LogImageSigning, ae.Log)
	require.Nil(t, result)
}

// TestSignImage_AppendFailurePublishesNothing checks that a signature whose
// transparency-log append fails is never published: no attestation
// manifest, cosign tag or referrer reaches the registry.
func TestSignImage_AppendFailurePublishesNothing(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	signer, _ := tlogSigner(t, f, failingTlog{})
	f.registry.mu.Lock()
	manifests, uploads := len(f.registry.manifests), f.registry.uploads
	f.registry.mu.Unlock()

	_, err := signer.SignImage(t.Context(), f.ref, nil)
	var ae *tlog.AppendError
	require.ErrorAs(t, err, &ae)

	f.registry.mu.Lock()
	defer f.registry.mu.Unlock()
	require.Equal(t, manifests, len(f.registry.manifests), "no attestation manifest or cosign tag is published")
	require.Equal(t, uploads, f.registry.uploads, "no attestation blob is uploaded")
	require.Zero(t, len(f.registry.referring), "no referrer is published")
}

type unsupportedLogKey struct{}

func (unsupportedLogKey) KeyType(context.Context) (qrdbsdk.HeadSignatureType, error) {
	var none qrdbsdk.HeadSignatureType
	return none, &tlog.UnsupportedKeyError{CA: "log-ca", Key: "RSA-2048"}
}

type noVlog struct{}

func (noVlog) Vlog() transport.VlogClient { return nil }

// TestSignImage_UnsupportedLogKeyPublishesNothing checks that a signature is
// not published when the CA key cannot sign the log's heads, for which the
// node appender skips an entry.
func TestSignImage_UnsupportedLogKeyPublishesNothing(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	signer, _ := tlogSigner(t, f, tlog.NewNodeAppender(noVlog{}, tlog.NodeAppenderConfig{
		Tenant: "system", Keys: unsupportedLogKey{},
	}))
	f.registry.mu.Lock()
	manifests, uploads := len(f.registry.manifests), f.registry.uploads
	f.registry.mu.Unlock()

	result, err := signer.SignImage(t.Context(), f.ref, nil)
	var ae *tlog.AppendError
	require.ErrorAs(t, err, &ae)
	require.True(t, tlog.IsUnsupportedKey(err), "the error names the key: %v", err)
	require.Nil(t, result)

	f.registry.mu.Lock()
	defer f.registry.mu.Unlock()
	require.Equal(t, manifests, len(f.registry.manifests), "no attestation manifest or cosign tag is published")
	require.Equal(t, uploads, f.registry.uploads, "no attestation blob is uploaded")
	require.Zero(t, len(f.registry.referring), "no referrer is published")
}
