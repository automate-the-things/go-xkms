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

package tlog

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/ca/checkpoint"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// LogKeyError refuses an extra signer that holds a key of the log itself: its
// line would look like a second key's and be the log's own.
type LogKeyError struct {
	// Signer is the key name of the refused extra signer.
	Signer string
}

func (e *LogKeyError) Error() string {
	return fmt.Sprintf("tlog: extra signer %q holds the log's own key", e.Signer)
}

// AddSignatures returns the signed checkpoint note with one more signature
// line per extra signer. The text and every line already on the note stay
// byte for byte as they are, and each new line covers the same text.
//
// own are the verifiers of the log's own head keys. A checkpoint one of them
// did not sign is refused (checkpoint.ErrSignatureMissing). An extra signer
// with the key name and key ID of another line
// (checkpoint.ErrDuplicateSignature) or with a key of the log (*LogKeyError)
// is refused, and so is a result of more than checkpoint.MaxSignatures lines
// (checkpoint.ErrTooManySignatures). All of this is checked before any extra
// signer is used. When one of them fails to sign, no note is returned.
func AddSignatures(note []byte, own []*checkpoint.Verifier, extra ...*checkpoint.Signer) ([]byte, error) {
	_, opened, err := checkpoint.OpenCheckpointSignedBy(note, own)
	if err != nil {
		return nil, err
	}
	if len(extra) == 0 || slices.Contains(extra, nil) {
		return nil, checkpoint.ErrNoSigner
	}
	lines := slices.Concat(opened.Verified, opened.Unverified)
	if n := len(lines) + len(extra); n > checkpoint.MaxSignatures {
		return nil, &errs.Detail{Err: checkpoint.ErrTooManySignatures, Detail: strconv.Itoa(n)}
	}
	for _, s := range extra {
		if slices.ContainsFunc(own, func(v *checkpoint.Verifier) bool { return v.SameKey(s.Verifier()) }) {
			return nil, &LogKeyError{Signer: s.Name()}
		}
		line := checkpoint.Signature{Name: s.Name(), KeyID: s.KeyID()}
		if slices.ContainsFunc(lines, func(l checkpoint.Signature) bool { return l.Name == line.Name && l.KeyID == line.KeyID }) {
			return nil, &errs.Detail{Err: checkpoint.ErrDuplicateSignature, Detail: line.Name}
		}
		lines = append(lines, line)
	}
	signed, err := checkpoint.Sign(opened.Text, extra...)
	if err != nil {
		return nil, err
	}
	// signed is the text, a blank line and the new signature lines.
	return slices.Concat(note, signed[len(opened.Text)+1:]), nil
}

// HeadVerifierSource gives the verifiers of a log's own head keys, each of
// which must have signed a head of the log (*HeadSignerProvider).
type HeadVerifierSource interface {
	HeadVerifiers(ctx context.Context, log qrdbsdk.HeadSignerRequest) ([]*checkpoint.Verifier, error)
}

var _ HeadVerifierSource = (*HeadSignerProvider)(nil)

// HeadVerifiers returns the verifier of the CA's current key under the key
// name of the log that log's TenantID, Database and Log name. A head signed
// before the CA key was rotated does not verify under it.
func (p *HeadSignerProvider) HeadVerifiers(ctx context.Context, log qrdbsdk.HeadSignerRequest) ([]*checkpoint.Verifier, error) {
	signer, cert, err := p.caKey(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := signatureType(cert, signer.Public(), ""); err != nil {
		return nil, err
	}
	name, err := keyName(log)
	if err != nil {
		return nil, err
	}
	s, err := checkpoint.NewSigner(name, signer)
	if err != nil {
		return nil, fmt.Errorf("tlog: verifier of CA %q: %w", cert.Subject.CommonName, err)
	}
	return []*checkpoint.Verifier{s.Verifier()}, nil
}

// Cosigner adds extra signatures to the checkpoints of the node's logs.
type Cosigner struct {
	// Heads gives the verifiers of each log's own head keys.
	Heads HeadVerifierSource
	// Database is the database the logs are in. Empty is go-qrdb's default.
	Database string
	// Signers are the extra signers, each over a key of its own. They sign
	// every checkpoint that is handed out, concurrently.
	Signers []*checkpoint.Signer
}

// Cosign returns note, a checkpoint of tenant's log, with one more signature
// line per extra signer, as AddSignatures does. Without extra signers, or on a
// nil Cosigner, it returns note as it is.
func (c *Cosigner) Cosign(ctx context.Context, tenant, log string, note []byte) ([]byte, error) {
	if c == nil || len(c.Signers) == 0 {
		return note, nil
	}
	if c.Heads == nil {
		return nil, checkpoint.ErrNoVerifier
	}
	database := c.Database
	if database == "" {
		database = transport.DefaultDatabaseScope
	}
	own, err := c.Heads.HeadVerifiers(ctx, qrdbsdk.HeadSignerRequest{TenantID: tenant, Database: database, Log: log})
	if err != nil {
		return nil, err
	}
	return AddSignatures(note, own, c.Signers...)
}
