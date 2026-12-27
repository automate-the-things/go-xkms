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

package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var errDigestOnly = errors.New("test: this signer needs the whole message")

// messageOnlyBackend wraps a real backend whose signers hash the message
// themselves and refuse a digest, as a phone key's does.
type messageOnlyBackend struct{ Backend }

func (b messageOnlyBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	signer, err := b.Backend.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return messageOnlySigner{key: signer}, nil
}

type messageOnlySigner struct{ key crypto.Signer }

func (s messageOnlySigner) Public() crypto.PublicKey { return s.key.Public() }

func (s messageOnlySigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errDigestOnly
}

func (s messageOnlySigner) SignMessage(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return crypto.SignMessage(s.key, r, msg, opts)
}

// messageOnlyService is a service whose software backend signs whole
// messages only, holding the P-256 key "phone-key".
func messageOnlyService(t *testing.T) *XKMSService {
	t.Helper()
	svc := admissionService(t)
	genKey(t, svc, "", "phone-key", "ecdsa", 0)
	svc.backends["software"] = messageOnlyBackend{svc.backends["software"]}
	return svc
}

// TestSign_GivesAMessageSignerTheMessage proves the Sign servicer hands a
// signer that hashes the message itself the message, and that a request
// holding only a digest keeps the signer's refusal.
func TestSign_GivesAMessageSignerTheMessage(t *testing.T) {
	svc := messageOnlyService(t)
	msg := []byte("servicer message")
	digest := sha256.Sum256(msg)

	resp, err := svc.Sign(ctxFor(""), &transport.SignRequest{Backend: "software", KeyID: "phone-key", Data: msg, Hash: "SHA-256"})
	require.NoError(t, err)
	signer, err := svc.SystemKeySigner(context.Background(), "software", "phone-key")
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), digest[:], resp.Signature))

	for name, req := range map[string]*transport.SignRequest{
		"data is digest": {Hash: "SHA-256", DataIsDigest: true},
		"hash NONE":      {Hash: "NONE"},
	} {
		t.Run(name, func(t *testing.T) {
			req.Backend, req.KeyID, req.Data = "software", "phone-key", digest[:]
			_, err := svc.Sign(ctxFor(""), req)
			require.ErrorIs(t, err, errDigestOnly)
			require.ErrorIs(t, err, ErrSigningFailed)
		})
	}
}

// TestSystemKeySigner_SignMessage proves the system key signer hands the
// message on, and admits the key for a message as it does for a digest.
func TestSystemKeySigner_SignMessage(t *testing.T) {
	svc := messageOnlyService(t)
	signer, err := svc.SystemKeySigner(context.Background(), "software", "phone-key")
	require.NoError(t, err)
	msg := []byte("system message")
	digest := sha256.Sum256(msg)

	sig, err := crypto.SignMessage(signer, rand.Reader, msg, crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), digest[:], sig))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.ErrorIs(t, err, errDigestOnly)

	_, err = svc.RevokeKey(context.Background(), &transport.RevokeKeyRequest{Backend: "software", KeyID: "phone-key", Reason: "compromised"})
	require.NoError(t, err)
	_, err = crypto.SignMessage(signer, rand.Reader, msg, crypto.SHA256)
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable, "a revoked key signs no message")
}

// TestKeyHandle_SignMessage proves a handle of the package helpers hands the
// message on, so that a certificate request signed through it verifies, and
// that every message is one audited use.
func TestKeyHandle_SignMessage(t *testing.T) {
	svc := messageOnlyService(t)
	ctx := context.Background()
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	signer, err := SignerByID(ctx, "software:signing:ecdsa-p256:phone-key")
	require.NoError(t, err)

	require.NotPanics(t, func() {
		_, err = crypto.SignMessage(signer, rand.Reader, []byte("message"), crypto.Hash(99))
	})
	require.Error(t, err, "an unknown hash is refused")

	before := len(keyUseEvents(rec, "phone-key"))
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "phone"}}, signer)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	assert.Len(t, keyUseEvents(rec, "phone-key")[before:], 1, "one event per message")

	sinkErr := errors.New("audit chain unavailable")
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: sinkErr})
	_, err = crypto.SignMessage(signer, rand.Reader, []byte("message"), crypto.SHA256)
	require.ErrorIs(t, err, sinkErr, "a message that cannot be audited is not signed")
}

// TestSignHelper_GivesAMessageSignerTheMessage proves the package Sign
// helper hands the message on.
func TestSignHelper_GivesAMessageSignerTheMessage(t *testing.T) {
	messageOnlyService(t)
	ctx := context.Background()
	msg := []byte("helper message")
	digest := sha256.Sum256(msg)
	sig, err := Sign(ctx, "software:signing:ecdsa-p256:phone-key", msg, nil)
	require.NoError(t, err)
	signer, err := SignerByID(ctx, "software:signing:ecdsa-p256:phone-key")
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), digest[:], sig))
}
