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

//go:build frost

package mcp

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// frostToolResult returns a FROST tool's result as T, failing the test on a
// tool error or another result type.
func frostToolResult[T any](t *testing.T, result interface{}, err error) T {
	t.Helper()
	require.NoError(t, err)
	typed, ok := result.(T)
	require.Truef(t, ok, "unexpected result type %T", result)
	return typed
}

// newFrostRoundServer returns an MCP server over a FROST backend in a real
// keystore. A signing round is a key use the shared gate resolves and audits,
// so unlike newFrostMCPServer's mock the keystore must find the key.
func newFrostRoundServer(t *testing.T) *Server {
	t.Helper()
	provider, err := frost.NewBackend(&frost.Config{
		DAOs:             testutil.NewMemoryDAOFactory(),
		SecretBackend:    newFrostSecretBackend(),
		Algorithm:        types.FrostAlgorithmEd25519,
		DefaultThreshold: 2,
		DefaultTotal:     3,
	})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"frost": backend},
		DefaultBackend: "frost",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	server, err := NewServer(&Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	return server
}

// TestFrostMCP_FullRound runs a two-of-three signing round through the MCP
// tools alone: every value a tool returns is handed to the next tool
// unchanged, so the tools agree on field names, encoding and on which value
// is the hiding and which the binding one. The service is one per process, so
// both participants use one server, each with its package under its own key ID.
func TestFrostMCP_FullRound(t *testing.T) {
	ctx := context.Background()
	keyIDs := []string{"round-key", "round-key-second"}
	server := newFrostRoundServer(t)

	result, err := server.handleFrostGenerateKey(ctx, frostReq(t, "frost.generateKey", FrostGenerateKeyParams{
		KeyID: keyIDs[0], Threshold: 2, Total: 3, DealerMode: true,
	}))
	generated := frostToolResult[FrostGenerateKeyResult](t, result, err)
	require.Len(t, generated.Packages, 3)
	require.NotEmpty(t, generated.GroupPublicKey)

	// Each participant imports its own package and reads it back.
	for i, keyID := range keyIDs {
		pkg := generated.Packages[i]
		pkg.KeyID = keyID
		result, err = server.handleFrostImportKey(ctx, frostReq(t, "frost.importKey", FrostImportKeyParams{Package: pkg}))
		imported := frostToolResult[FrostImportKeyResult](t, result, err)
		assert.True(t, imported.Success)
		assert.Equal(t, pkg.ParticipantID, imported.ParticipantID)

		result, err = server.handleFrostGetKey(ctx, frostReq(t, "frost.getKey", FrostGetKeyParams{KeyID: keyID}))
		info := frostToolResult[FrostKeyInfo](t, result, err)
		assert.Equal(t, keyID, info.KeyID)
		assert.Equal(t, pkg.ParticipantID, info.ParticipantID)
		assert.Equal(t, generated.GroupPublicKey, info.GroupPublicKey)

		result, err = server.handleFrostListKeys(ctx, frostReq(t, "frost.listKeys", struct{}{}))
		listed := frostToolResult[FrostListKeysResult](t, result, err)
		listedIDs := make([]string, 0, len(listed.Keys))
		for _, key := range listed.Keys {
			listedIDs = append(listedIDs, key.KeyID)
		}
		assert.ElementsMatch(t, keyIDs[:i+1], listedIDs)
	}

	// Round 1: nonces stay with their participant, commitments are shared.
	nonces := make([]FrostGenerateNoncesResult, len(keyIDs))
	commitments := make([]FrostCommitment, len(keyIDs))
	for i, keyID := range keyIDs {
		result, err = server.handleFrostGenerateNonces(ctx, frostReq(t, "frost.generateNonces", FrostGenerateNoncesParams{KeyID: keyID}))
		nonces[i] = frostToolResult[FrostGenerateNoncesResult](t, result, err)
		commitments[i] = FrostCommitment{
			ParticipantID:     nonces[i].ParticipantID,
			HidingCommitment:  nonces[i].HidingCommitment,
			BindingCommitment: nonces[i].BindingCommitment,
		}
	}
	require.NotEqual(t, nonces[0].ParticipantID, nonces[1].ParticipantID)

	// Round 2: each participant signs with its own nonces.
	message := hex.EncodeToString([]byte("a message two of three participants sign"))
	shares := make([]FrostSignatureShare, len(keyIDs))
	for i, keyID := range keyIDs {
		result, err = server.handleFrostSignRound(ctx, frostReq(t, "frost.signRound", FrostSignRoundParams{
			KeyID:             keyID,
			Message:           message,
			SessionID:         nonces[i].SessionID,
			HidingNonce:       nonces[i].HidingNonce,
			BindingNonce:      nonces[i].BindingNonce,
			HidingCommitment:  nonces[i].HidingCommitment,
			BindingCommitment: nonces[i].BindingCommitment,
			Commitments:       commitments,
		}))
		signed := frostToolResult[FrostSignRoundResult](t, result, err)
		require.NotEmpty(t, signed.SignatureShare)
		assert.Equal(t, nonces[i].ParticipantID, signed.ParticipantID)
		shares[i] = FrostSignatureShare{
			ParticipantID: signed.ParticipantID,
			SessionID:     signed.SessionID,
			Share:         signed.SignatureShare,
		}
	}

	result, err = server.handleFrostAggregate(ctx, frostReq(t, "frost.aggregate", FrostAggregateParams{
		KeyID: keyIDs[0], Message: message, Commitments: commitments, Shares: shares, Verify: true,
	}))
	aggregated := frostToolResult[FrostAggregateResult](t, result, err)
	assert.True(t, aggregated.Verified)
	require.NotEmpty(t, aggregated.Signature)

	// Either participant can check the signature; it holds for this message only.
	for _, keyID := range keyIDs {
		for candidate, valid := range map[string]bool{
			message: true,
			hex.EncodeToString([]byte("another message")): false,
		} {
			result, err = server.handleFrostVerify(ctx, frostReq(t, "frost.verify", FrostVerifyParams{
				KeyID: keyID, Message: candidate, Signature: aggregated.Signature,
			}))
			assert.Equal(t, valid, frostToolResult[FrostVerifyResult](t, result, err).Valid)
		}
	}
}
