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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newAdmissionPolicyEnforcer is newPolicyEnforcer with a key policy store,
// so a use the crypto policy refuses can be checked to charge nothing.
func newAdmissionPolicyEnforcer(t *testing.T) *policyEnforcer {
	t.Helper()
	svc := admissionService(t)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	return &policyEnforcer{svc: svc, store: store, revisions: map[string]uint64{}}
}

// aeadListingBackend lists the backend keys cns names, each one version's,
// under another AEAD, so a policy can refuse those versions and permit the
// others.
type aeadListingBackend struct {
	Backend
	cns       map[string]bool
	algorithm types.SymmetricAlgorithm
}

func (b aeadListingBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := b.Backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	listed := make([]*types.KeyAttributes, len(keys))
	for i, attrs := range keys {
		listed[i] = attrs
		if b.cns[attrs.CN] {
			changed := *attrs
			changed.SymmetricAlgorithm = b.algorithm
			listed[i] = &changed
		}
	}
	return listed, nil
}

// requireOnePolicyDenial checks that rec holds one event for keyID, the
// policy_denied denial of version.
func requireOnePolicyDenial(t *testing.T, rec *audittest.Recorder, keyID, version string) {
	t.Helper()
	events := keyUseEvents(rec, keyID)
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonPolicyDenied, events[0].Details["reason"])
	assert.Equal(t, version, events[0].Details["version"])
}

// TestKeyUseAudit_DecryptRefusedByCryptoPolicyIsOneDenial pins that a
// decryption the crypto policy refuses for the version it selects, on a key
// another version of which the policy permits, is one policy_denied event
// and charges no use: never an allow followed by a refusal.
func TestKeyUseAudit_DecryptRefusedByCryptoPolicyIsOneDenial(t *testing.T) {
	cases := map[string]struct {
		requested uint32
		// refused are the versions listed under the refused AEAD.
		refused []uint32
		// disabled, when not 0, is the permitted version, disabled.
		disabled uint32
		// recorded is the version detail of the event.
		recorded string
	}{
		"the refused version is named":                  {requested: 1, refused: []uint32{1}, recorded: "1"},
		"only a disabled version is permitted":          {refused: []uint32{1, 3}, disabled: 2, recorded: "3,1"},
		"named, and only a disabled version is allowed": {requested: 1, refused: []uint32{1, 3}, disabled: 2, recorded: "1"},
	}
	verbs := map[string]func(*testing.T, *XKMSService, *transport.EncryptResponse, uint32){
		"Decrypt": func(t *testing.T, svc *XKMSService, sealed *transport.EncryptResponse, version uint32) {
			_, err := svc.Decrypt(context.Background(), &transport.DecryptRequest{
				Backend: "software", KeyID: "sealed", KeyVersion: version,
				Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode,
			})
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
		},
		"DecryptBatch": func(t *testing.T, svc *XKMSService, sealed *transport.EncryptResponse, version uint32) {
			resp, err := svc.DecryptBatch(context.Background(), &transport.DecryptBatchRequest{
				Backend: "software", KeyID: "sealed",
				Items: []transport.DecryptBatchItem{{
					KeyVersion: version,
					Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode,
				}},
			})
			require.NoError(t, err)
			require.Len(t, resp.Results, 1)
			assert.NotEmpty(t, resp.Results[0].Error)
			assert.Empty(t, resp.Results[0].Plaintext)
		},
	}
	for verb, decrypt := range verbs {
		for name, tc := range cases {
			t.Run(verb+"/"+name, func(t *testing.T) {
				ctx := context.Background()
				e := newAdmissionPolicyEnforcer(t)
				genKey(t, e.svc, "", "sealed", "aes-256-gcm", 0)
				sealed, err := e.svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "sealed", Plaintext: []byte("p")})
				require.NoError(t, err)
				rotate(t, e.svc, "", "sealed")
				require.Equal(t, uint32(3), rotate(t, e.svc, "", "sealed"))
				k, err := e.svc.resolveKeyIn(ctx, "software", "sealed")
				require.NoError(t, err)
				cns := make(map[string]bool)
				for _, n := range tc.refused {
					v, err := k.attrsOf(n)
					require.NoError(t, err)
					cns[v.attrs.CN] = true
				}
				e.svc.backends["software"] = aeadListingBackend{Backend: e.svc.backends["software"], cns: cns, algorithm: types.SymmetricAES128GCM}
				if tc.disabled != 0 {
					_, err = e.svc.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "sealed", Version: tc.disabled})
					require.NoError(t, err)
				}
				e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADAES256GCM)})
				rec := &audittest.Recorder{}
				e.svc.SetKeyUseAuditLogger(rec)
				usage := keyUsageOf(t, e.svc, "sealed")

				decrypt(t, e.svc, sealed, tc.requested)

				requireOnePolicyDenial(t, rec, "sealed", tc.recorded)
				assert.Equal(t, usage, keyUsageOf(t, e.svc, "sealed"), "a refused use charges nothing")
			})
		}
	}
}

// TestKeyUseAudit_EncryptRefusedAtAdmissionIsADenial pins that an encryption
// the crypto policy stops allowing between the first check and admission
// leaves one policy_denied event per item, and charges no use.
func TestKeyUseAudit_EncryptRefusedAtAdmissionIsADenial(t *testing.T) {
	verbs := map[string]func(context.Context, *XKMSService) error{
		"Encrypt": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "sealed", Plaintext: []byte("p")})
			return err
		},
		"EncryptBatch": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{
				Backend: "software", KeyID: "sealed", Items: []transport.EncryptBatchItem{{Plaintext: []byte("p")}},
			})
			return err
		},
	}
	for name, encrypt := range verbs {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e := newAdmissionPolicyEnforcer(t)
			genKey(t, e.svc, "", "sealed", "aes-256-gcm", 0)
			require.NoError(t, encrypt(ctx, e.svc), "no policy limits the key's AEAD")
			rec := &audittest.Recorder{}
			e.svc.SetKeyUseAuditLogger(rec)
			usage := keyUsageOf(t, e.svc, "sealed")
			testHookEncryptBeforeAdmit = func() {
				testHookEncryptBeforeAdmit = nil
				e.operator(t, cryptoagility.UseStoredSecret, []string{string(types.AEADChaCha20Poly1305)})
			}
			t.Cleanup(func() { testHookEncryptBeforeAdmit = nil })

			require.ErrorIs(t, encrypt(ctx, e.svc), cryptoagility.ErrNoAllowedAlgorithm)

			requireOnePolicyDenial(t, rec, "sealed", "1")
			assert.Equal(t, usage, keyUsageOf(t, e.svc, "sealed"), "a refused use charges nothing")
		})
	}
}

// keyUsageOf is the stored usage of keyID, zero when nothing is recorded.
func keyUsageOf(t *testing.T, svc *XKMSService, keyID string) keypolicy.Usage {
	t.Helper()
	store, err := svc.requirePolicyStore()
	require.NoError(t, err)
	rec, _, err := store.Load(context.Background(), "", "software", keyID)
	require.NoError(t, err)
	return rec.Usage
}
