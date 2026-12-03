// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package ssh

import (
	"context"
	"io"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// ContextSigner is a remote signer whose signatures can run under a
// caller's context. The REST, gRPC and MCP signers returned by
// Keys().Signer implement it; their plain Sign and SignWithAlgorithm run
// unbounded, so a signer outlives the context of the lookup that
// returned it.
type ContextSigner interface {
	gossh.AlgorithmSigner
	SignWithAlgorithmContext(ctx context.Context, rand io.Reader, data []byte, algorithm string) (*gossh.Signature, error)
}

// BoundSigner returns a signer that bounds each signature of s by
// timeout: every call gets its own deadline, so a server that never
// answers one sign request fails that signature instead of hanging the
// caller. A signer that is not a ContextSigner (a local key) is returned
// unchanged.
func BoundSigner(s gossh.Signer, timeout time.Duration) gossh.Signer {
	cs, ok := s.(ContextSigner)
	if !ok {
		return s
	}
	b := &boundSigner{s: cs, timeout: timeout}
	if ms, ok := s.(gossh.MultiAlgorithmSigner); ok {
		return &boundMultiSigner{boundSigner: b, algorithms: ms.Algorithms()}
	}
	return b
}

type boundSigner struct {
	s       ContextSigner
	timeout time.Duration
}

func (b *boundSigner) PublicKey() gossh.PublicKey { return b.s.PublicKey() }

func (b *boundSigner) Sign(rand io.Reader, data []byte) (*gossh.Signature, error) {
	return b.SignWithAlgorithm(rand, data, "")
}

func (b *boundSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()
	return b.s.SignWithAlgorithmContext(ctx, rand, data, algorithm)
}

type boundMultiSigner struct {
	*boundSigner
	algorithms []string
}

func (b *boundMultiSigner) Algorithms() []string { return b.algorithms }
