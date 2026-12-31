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

//go:build tpm_simulator

package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"slices"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/go-cose"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// referenceImages are the digests of the image a platform boots into the
// test PCR: the one it booted, the one a signed CoRIM registers, and one
// nobody registered.
var (
	bootedImage     = sha256.Sum256([]byte("bootloader-v1"))
	registeredImage = sha256.Sum256([]byte("bootloader-v2"))
	unknownImage    = sha256.Sum256([]byte("bootloader-v3"))
)

// referenceFixture is a simulator fixture whose service trusts signer for
// reference values and reads a boot event log extending bootedImage into the
// test PCR, which the simulator has booted.
func referenceFixture(t *testing.T, signer *ecdsa.PrivateKey) *fixture {
	t.Helper()
	log := &evidence.EventLog{
		SpecID: evidence.SpecID{DigestSizes: map[tpm2.TPMAlgID]int{tpm2.TPMAlgSHA256: sha256.Size}},
		Events: []evidence.Event{{
			Index:   1,
			PCR:     testPCR,
			Type:    1,
			Digests: map[tpm2.TPMAlgID][]byte{tpm2.TPMAlgSHA256: bootedImage[:]},
		}},
	}
	f := newSimFixture(t, func(c *Config) {
		c.ReferenceSigner = &refvalue.VerifyOptions{PublicKey: &signer.PublicKey}
		c.EventLog = func() (*evidence.EventLog, error) { return log, nil }
	})
	boot(t, f.tpm.Transport(), bootedImage[:])
	return f
}

// boot resets the test PCR and extends image into it, as booting image does.
func boot(t *testing.T, tpm transport.TPM, image []byte) {
	t.Helper()
	handle := tpm2.AuthHandle{Handle: tpm2.TPMHandle(testPCR), Auth: tpm2.PasswordAuth(nil)}
	_, err := tpm2.PCRReset{PCRHandle: handle}.Execute(tpm)
	require.NoError(t, err)
	_, err = tpm2.PCRExtend{
		PCRHandle: handle,
		Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: image}}},
	}.Execute(tpm)
	require.NoError(t, err)
}

func newSigner(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// unsignedReference is a CoRIM registering image as the first event of the
// test PCR.
func unsignedReference(t *testing.T, image []byte) []byte {
	t.Helper()
	return unsignedReferenceValue(t, referenceValue{pcr: testPCR, alg: swid.Sha256, digest: image})
}

// referenceValue is the one PCR measurement of a test CoRIM: digest, of the
// algorithm alg, is the final value of pcr or, for a component, that of the
// first event measured into it.
type referenceValue struct {
	pcr    uint
	alg    uint64
	digest []byte
	final  bool
}

// unsignedReferenceValue is a CoRIM stating v.
func unsignedReferenceValue(t *testing.T, v referenceValue) []byte {
	t.Helper()
	class := comid.NewClassOID("1.3.6.1.4.1.29377.200.1")
	if !v.final {
		class = class.SetIndex(0)
	}
	m, err := comid.NewMeasurement(uint64(v.pcr), comid.UintType)
	require.NoError(t, err)
	m.AddDigest(v.alg, v.digest)
	c := comid.NewComid().SetTagIdentity("boot-image", 0).AddReferenceValue(comid.ReferenceValue{
		Environment:  comid.Environment{Class: class},
		Measurements: *comid.NewMeasurements().AddMeasurement(m),
	})
	require.NotNil(t, c)
	u := corim.NewUnsignedCorim().SetID("boot-image-v2").AddComid(*c)
	require.NotNil(t, u)
	payload, err := u.ToCBOR()
	require.NoError(t, err)
	return payload
}

// signedReference is unsignedReference signed by key as a COSE_Sign1 CoRIM.
func signedReference(t *testing.T, key *ecdsa.PrivateKey, image []byte) []byte {
	t.Helper()
	return signReference(t, key, unsignedReference(t, image))
}

// signReference is the CoRIM payload signed by key as a COSE_Sign1 CoRIM.
func signReference(t *testing.T, key *ecdsa.PrivateKey, payload []byte) []byte {
	t.Helper()
	meta, err := corim.NewMeta().SetSigner("Example Reference Value Provider", nil).ToCBOR()
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Payload = payload
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmES256)
	msg.Headers.Protected[cose.HeaderLabelContentType] = corim.ContentType
	msg.Headers.Protected[corim.HeaderLabelCorimMeta] = meta
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	require.NoError(t, err)
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	out, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return out
}

func TestService_UpdateBranchFromReferenceValues(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(pcrBranch(), "next"))
	sealed := f.sealObject("acme", "disk-key", "boot", []byte("secret"))
	_, err := f.unseal("acme", sealed)
	require.NoError(t, err)

	corim := signedReference(t, signer, registeredImage[:])
	updated, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "next", corim)
	require.NoError(t, err)
	predicted := sha256.Sum256(append(make([]byte, sha256.Size), registeredImage[:]...))
	assert.Equal(t, predicted[:], updated.Branches[1].Conditions[0].PCRValues[testPCR])
	assert.NotEqual(t, predicted[:], updated.Branches[0].Conditions[0].PCRValues[testPCR], "only the named branch is updated")
	assert.Nil(t, updated.Branches[0].Reference)
	digest := sha256.Sum256(corim)
	assert.Equal(t, &Reference{
		ID:     "boot-image-v2",
		Signer: "Example Reference Value Provider",
		Digest: digest[:],
	}, updated.Branches[1].Reference)

	_, err = f.unseal("acme", sealed)
	require.NoError(t, err, "the booted image still satisfies the current branch")
	v, err := f.svc.VerifyPolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Equal(t, []BranchVerification{
		{Name: "current", Match: true, Approved: true},
		{Name: "next", Match: false, Mismatched: []uint{testPCR}, Approved: true, Reference: updated.Branches[1].Reference},
	}, v.Branches, "verify reports the next branch approved for the registered image")

	boot(t, f.tpm.Transport(), registeredImage[:])
	secret, err := f.unseal("acme", sealed)
	require.NoError(t, err, "the registered image unseals through the next branch")
	assert.Equal(t, []byte("secret"), secret)

	boot(t, f.tpm.Transport(), unknownImage[:])
	_, err = f.unseal("acme", sealed)
	require.Error(t, err, "an image the CoRIM does not register stays refused")

	boot(t, f.tpm.Transport(), registeredImage[:])
	captured, err := f.svc.recapturePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Nil(t, captured.Branches[1].Reference, "a live capture drops the reference")
}

// TestService_RevokeReachesEveryBoundObject proves the SPEC clause "shared by
// many keys and sealed objects": two keys and a sealed object on one policy
// are all released after one signed-CoRIM branch update, and all refused by
// one revocation.
func TestService_RevokeReachesEveryBoundObject(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(pcrBranch(), "next"))
	a := f.createKey("acme", "signer-a", "boot", nil)
	b := f.createKey("acme", "signer-b", "boot", nil)
	sealed := f.sealObject("acme", "disk-key", "boot", []byte("secret"))

	objects, err := f.svc.ObjectsOf(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"key/signer-a", "key/signer-b", "sealed/disk-key"}, objects)

	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "next", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	boot(t, f.tpm.Transport(), registeredImage[:])
	require.NoError(t, f.sign("acme", a), "the updated branch releases the first key")
	require.NoError(t, f.sign("acme", b), "the updated branch releases the second key")
	secret, err := f.unseal("acme", sealed)
	require.NoError(t, err, "the updated branch releases the sealed object")
	assert.Equal(t, []byte("secret"), secret)

	_, err = f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.ErrorIs(t, f.sign("acme", a), ErrPolicyRevoked)
	require.ErrorIs(t, f.sign("acme", b), ErrPolicyRevoked)
	_, err = f.unseal("acme", sealed)
	require.Error(t, err, "revocation refuses the sealed object too")
}

// TestService_UpdateBranchRestoresOnlyTheNamedBranch proves that updating
// one branch of a revoked legacy policy, whose branches carry the default
// names, re-signs that branch alone: the revoked sibling still refuses the
// image it was captured for.
func TestService_UpdateBranchRestoresOnlyTheNamedBranch(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", pcrBranch(), pcrBranch())
	key := f.createKey("acme", "signer", "boot", nil)
	require.NoError(t, f.sign("acme", key), "both branches release the booted image")

	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)

	updated, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	require.Len(t, updated.Approvals, 2)
	assert.NotNil(t, updated.Approvals[0], "the named branch is re-signed")
	assert.Nil(t, updated.Approvals[1], "the revoked sibling stays revoked")

	require.Error(t, f.sign("acme", key), "branch-2 still refuses the image it was revoked for")
	v, err := f.svc.VerifyPolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.True(t, v.Branches[0].Approved)
	assert.False(t, v.Branches[1].Approved, "verify reports branch-2 revoked")

	boot(t, f.tpm.Transport(), registeredImage[:])
	require.NoError(t, f.sign("acme", key), "the restored branch releases the registered image")

	_, err = f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked, "a partly restored policy can be revoked again")
}

// TestService_UpdateBranchRestoresALegacyBranchByItsDefaultName proves a
// policy stored before branches had names is read with the names
// docs/tpm-policies gives them, branch-1, branch-2, ..., and an update naming
// one restores that branch alone.
func TestService_UpdateBranchRestoresALegacyBranchByItsDefaultName(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", pcrBranch(), pcrBranch())
	key := f.createKey("acme", "signer", "boot", nil)
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)

	stored, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	for i := range stored.Branches {
		stored.Branches[i].Name = ""
	}
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))

	legacy, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Equal(t, "branch-1", legacy.Branches[0].Name)
	assert.Equal(t, "branch-2", legacy.Branches[1].Name)
	listed, err := f.registry.ListPolicies(f.ctx, "acme")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "branch-2", listed[0].Branches[1].Name)

	updated, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-2", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	require.Len(t, updated.Approvals, 2)
	assert.Nil(t, updated.Approvals[0], "branch-1 stays revoked")
	assert.NotNil(t, updated.Approvals[1], "branch-2 is re-signed")

	require.Error(t, f.sign("acme", key), "branch-1 still refuses the image it was revoked for")
	boot(t, f.tpm.Transport(), registeredImage[:])
	require.NoError(t, f.sign("acme", key), "branch-2 releases the registered image")
}

// TestService_UpdateBranchNeedsSignedReferenceValues proves no update
// restores a revoked branch without signed reference values: neither a pcr
// branch nor a branch without a pcr condition, such as a password recovery
// branch, is re-approved by an update with no CoRIM, and a refused update
// leaves the revoked branch revoked. The signed update of the pcr branch
// restores that branch alone: the recovery branch stays revoked, so its
// password does not authorize the key again on the old image.
func TestService_UpdateBranchNeedsSignedReferenceValues(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(authValueBranch(), "recovery"))
	key := f.createKey("acme", "signer", "boot", []byte("recovery-pin"))
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)

	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "current", nil)
	require.Error(t, err, "a pcr branch needs signed reference values")
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "recovery", nil)
	require.Error(t, err, "a revoked recovery branch is not restored without signed reference values")
	require.Error(t, f.sign("acme", key), "recovery stays revoked")

	updated, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "current", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	require.Len(t, updated.Approvals, 2)
	assert.NotNil(t, updated.Approvals[0], "the named branch is re-signed")
	assert.Nil(t, updated.Approvals[1], "the recovery branch stays revoked")
	require.Error(t, f.sign("acme", key), "the recovery branch's password does not authorize the key")
}

// TestService_UpdateBranchEnforcesThePoliciesInForce proves every policy given
// with an update judges the CoRIM's signature, a nil one limits nothing, and a
// refusal changes neither the branch nor the scope's epoch.
func TestService_UpdateBranchEnforcesThePoliciesInForce(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createPolicy("acme", "boot")
	before, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	corim := signedReference(t, signer, registeredImage[:])
	allow := func(name cryptoagility.Name) *cryptoagility.Policy {
		return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseReferenceValue, Allowed: []cryptoagility.Name{name}}}}
	}
	for _, policies := range [][]*cryptoagility.Policy{
		{allow("ECDSA-SHA384"), nil},
		{nil, allow("ECDSA-SHA384")},
		{allow("ECDSA-SHA256"), allow("ECDSA-SHA384")},
	} {
		_, err = f.svc.UpdatePolicy(f.ctx, "acme", "boot", "branch-1", corim, policies...)
		require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
		var refused *ReferenceValuesError
		require.ErrorAs(t, err, &refused)
	}
	after, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Equal(t, before, after)

	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", corim, allow("ECDSA-SHA256"), nil)
	require.NoError(t, err)
}

// TestService_ReapproveRefusesARevokedRecoveryBranchOfAPCRPolicy proves no
// unsigned call restores a revoked branch of a policy with a pcr condition:
// ReapprovePolicy refuses the policy, its password recovery branch
// included, and a policy of pcr branches alone.
func TestService_ReapproveRefusesARevokedRecoveryBranchOfAPCRPolicy(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", named(pcrBranch(), "current"), named(authValueBranch(), "recovery"))
	key := f.createKey("acme", "signer", "boot", []byte("recovery-pin"))
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.Error(t, f.sign("acme", key), "the revoked policy authorizes nothing")

	// No unsigned call restores a branch of a policy with a pcr condition,
	// its recovery branch included.
	_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	var branchErr *InvalidBranchError
	require.ErrorAs(t, err, &branchErr)
	assert.Equal(t, "current", branchErr.Branch)
	require.ErrorIs(t, err, ErrPCRConditionNeedsReference)
	stored, err := f.svc.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.False(t, stored.approved(), "every branch stays revoked")
	require.Error(t, f.sign("acme", key), "the recovery branch stays revoked")

	f.createComposite("acme", "measured", named(pcrBranch(), "current"), named(pcrBranch(), "next"))
	_, err = f.svc.RevokePolicy(f.ctx, "acme", "measured")
	require.NoError(t, err)
	_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "measured")
	require.ErrorIs(t, err, ErrPCRConditionNeedsReference)
}

// TestService_RetriedRevokeMovesTheCounter proves a revoke interrupted after
// it was stored, before the counter moved, is finished by its retry: the
// retry moves the counter, so the restored branch's approval, held offline
// in the key's record, no longer authorizes.
func TestService_RetriedRevokeMovesTheCounter(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", pcrBranch(), pcrBranch())
	key := f.createKey("acme", "signer", "boot", nil)
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-2", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	boot(t, f.tpm.Transport(), registeredImage[:])
	record := f.bindingRecord("acme", key)
	require.NoError(t, f.signOffline("acme", key, record), "the restored branch authorizes offline")

	// The interrupted revoke: the revocation is stored, the counter is not
	// moved.
	stored, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	stored.revoke()
	stored.revokeEpoch = readScopeCounter(t, f, "acme") + 1
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))
	require.NoError(t, f.signOffline("acme", key, record), "the interrupted revoke left the approval redeemable")

	revoked, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.False(t, revoked.approved())
	require.Error(t, f.signOffline("acme", key, record), "the retried revoke moved the counter")
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)
}

// restoreSecondBranch creates a two-branch policy, revokes it, restores its
// second branch alone and returns a key bound to it with its binding record,
// which authorizes offline.
func restoreSecondBranch(t *testing.T) (*fixture, *types.KeyAttributes, []byte) {
	t.Helper()
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", pcrBranch(), pcrBranch())
	key := f.createKey("acme", "signer", "boot", nil)
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-2", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	boot(t, f.tpm.Transport(), registeredImage[:])
	record := f.bindingRecord("acme", key)
	require.NoError(t, f.signOffline("acme", key, record), "the restored branch authorizes offline")
	return f, key, record
}

// storeApprovals replaces the stored approvals of the policy boot.
func storeApprovals(t *testing.T, f *fixture, approvals ...*Approval) {
	t.Helper()
	stored, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	stored.Approvals = approvals
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))
}

// TestService_RevokeOfAnUntrustedPartialApprovalMovesTheCounter proves a
// revoke of a policy whose stored partial approval no authority signed
// still moves the counter, so an approval exported before it stops
// authorizing.
func TestService_RevokeOfAnUntrustedPartialApprovalMovesTheCounter(t *testing.T) {
	f, key, record := restoreSecondBranch(t)
	storeApprovals(t, f, nil, &Approval{Epoch: 1, AuthorityGeneration: 1})
	require.NoError(t, f.signOffline("acme", key, record), "the exported approval is still redeemable")

	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.Error(t, f.signOffline("acme", key, record), "the revoke moved the counter")
}

// TestService_IncompletePartialApprovalIsNeverResigned proves a stored
// partial approval with no signature is not re-signed when another policy's
// revoke re-signs the scope.
func TestService_IncompletePartialApprovalIsNeverResigned(t *testing.T) {
	f, _, _ := restoreSecondBranch(t)
	f.createPolicy("acme", "other")
	storeApprovals(t, f, &Approval{Epoch: 1, AuthorityGeneration: 1}, nil)

	_, err := f.svc.RevokePolicy(f.ctx, "acme", "other")
	require.NoError(t, err)
	_, err = f.svc.Approvals("acme", "boot")
	require.ErrorIs(t, err, ErrPolicyRevoked, "the incomplete approval was not re-signed")
}

// TestService_PartialApprovalAuthorizesALaterBranch proves a policy whose
// earlier branch stays revoked authorizes through its restored later branch,
// through the registry and through the key's offline record, which stays at
// the binding record version every deployed reader takes.
func TestService_PartialApprovalAuthorizesALaterBranch(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", pcrBranch(), pcrBranch())
	key := f.createKey("acme", "signer", "boot", nil)
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-2", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)

	approvals, err := f.svc.Approvals("acme", "boot")
	require.NoError(t, err)
	require.Len(t, approvals, 1, "only branch-2 is approved, and no entry is nil")

	record := f.bindingRecord("acme", key)
	assert.Equal(t, uint8(3), record[4], "a version 3 reader, as deployed, takes the record")
	for name, sign := range map[string]func() error{
		"registry": func() error { return f.sign("acme", key) },
		"offline":  func() error { return f.signOffline("acme", key, record) },
	} {
		var mismatch *pkgtpm2.PolicyPCRMismatchError
		require.ErrorAs(t, sign(), &mismatch, name)
		// branch-1 is revoked and has no approval, so the refusal names
		// branch-2 as the first approved branch, not as policy branch 0.
		assert.Equal(t, 0, mismatch.Branch, name)
		assert.Contains(t, mismatch.Error(), "approved branch 0 of policy", name)
	}
	boot(t, f.tpm.Transport(), registeredImage[:])
	require.NoError(t, f.signOffline("acme", key, record), "the offline record authorizes through branch-2")
}

// TestService_PartialApprovalSurvivesRotationAndEpochChanges proves rotating
// the scope's authority and moving its counter for another policy re-sign
// only the restored branch of a partly restored policy: the restored image
// still authorizes and the revoked sibling's image does not, through the
// registry and through the refreshed offline record.
func TestService_PartialApprovalSurvivesRotationAndEpochChanges(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", pcrBranch(), pcrBranch())
	f.createComposite("acme", "other", pcrBranch())
	key := f.createKey("acme", "signer", "boot", nil)
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)

	check := func(step string) {
		t.Helper()
		p, err := f.svc.Policy(f.ctx, "acme", "boot")
		require.NoError(t, err)
		require.Len(t, p.Approvals, 2, step)
		assert.NotNil(t, p.Approvals[0], "%s: the restored branch is re-signed", step)
		assert.Nil(t, p.Approvals[1], "%s: the revoked sibling stays revoked", step)

		record := f.bindingRecord("acme", key)
		boot(t, f.tpm.Transport(), bootedImage[:])
		require.Error(t, f.sign("acme", key), "%s: the revoked sibling's image", step)
		require.Error(t, f.signOffline("acme", key, record), "%s: the revoked sibling's image, offline", step)
		boot(t, f.tpm.Transport(), registeredImage[:])
		require.NoError(t, f.sign("acme", key), "%s: the restored image", step)
		require.NoError(t, f.signOffline("acme", key, record), "%s: the restored image, offline", step)
	}
	check("restore")
	_, err = f.svc.RotateAuthority(f.ctx, "acme")
	require.NoError(t, err)
	check("rotation")
	_, err = f.svc.RevokePolicy(f.ctx, "acme", "other")
	require.NoError(t, err)
	check("another policy's revoke")
}

func TestService_UpdateBranchRefusals(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", pcrBranch(), authValueBranch())
	valid := signedReference(t, signer, registeredImage[:])
	tampered := signedReference(t, signer, registeredImage[:])
	tampered[len(tampered)-1] ^= 0xff

	tests := []struct {
		name   string
		branch string
		corim  []byte
		want   error
	}{
		{"unsigned", "branch-1", unsignedReference(t, registeredImage[:]), refvalue.ErrMalformed},
		{"wrong signer", "branch-1", signedReference(t, newSigner(t), registeredImage[:]), refvalue.ErrSignature},
		{"tampered", "branch-1", tampered, refvalue.ErrSignature},
		{"no such branch", "next", valid, ErrNoSuchBranch},
		{"no branch name", "", valid, ErrNoSuchBranch},
		{"branch without a pcr condition", "branch-2", valid, ErrNoPCRCondition},
	}
	before, err := f.svc.Approvals("acme", "boot")
	require.NoError(t, err)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", tt.branch, tt.corim)
			require.ErrorIs(t, err, tt.want)
		})
	}
	after, err := f.svc.Approvals("acme", "boot")
	require.NoError(t, err)
	assert.Equal(t, before, after, "a refused update leaves the approvals at their epoch")

	var branchErr *InvalidBranchError
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "next", valid)
	require.ErrorAs(t, err, &branchErr)
	assert.Equal(t, "next", branchErr.Branch)
	var refErr *ReferenceValuesError
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", tampered)
	require.ErrorAs(t, err, &refErr)
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "missing", "branch-1", valid)
	require.ErrorIs(t, err, ErrPolicyNotFound)
}

func TestService_UpdateBranchPredictionFailures(t *testing.T) {
	signer := newSigner(t)
	logErr := errors.New("event log unavailable")
	f := newSimFixture(t, func(c *Config) {
		c.ReferenceSigner = &refvalue.VerifyOptions{PublicKey: &signer.PublicKey}
		c.EventLog = func() (*evidence.EventLog, error) { return nil, logErr }
	})
	boot(t, f.tpm.Transport(), bootedImage[:])
	f.createPolicy("acme", "boot")

	_, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
	var refErr *ReferenceValuesError
	require.ErrorAs(t, err, &refErr)
	require.ErrorIs(t, err, logErr, "the log read failure explains the absent log")
	var evErr *evidence.Error
	require.ErrorAs(t, err, &evErr)
	assert.Equal(t, evidence.ClassAbsent, evErr.Class)
}

// The default event log is the kernel's, which never describes the
// simulator's PCRs, so a component update on it is refused.
func TestService_UpdateBranchKernelEventLog(t *testing.T) {
	signer := newSigner(t)
	f := newSimFixture(t, func(c *Config) {
		c.ReferenceSigner = &refvalue.VerifyOptions{PublicKey: &signer.PublicKey}
	})
	boot(t, f.tpm.Transport(), bootedImage[:])
	f.createPolicy("acme", "boot")

	_, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
	var refErr *ReferenceValuesError
	require.ErrorAs(t, err, &refErr)
}

// driftPCR is a second resettable PCR the coverage test selects beside
// testPCR and the CoRIM does not describe.
const driftPCR = 16

// TestService_UpdateBranchKeepsUncoveredPCRs proves a signed update approves
// only what its CoRIM covers: on a two-PCR branch whose second PCR has
// drifted since approval, the covered PCR takes the predicted value and the
// uncovered one keeps its approved value, not the drifted live one.
func TestService_UpdateBranchKeepsUncoveredPCRs(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	created := f.createComposite("acme", "boot", PCRBranch("sha256", driftPCR, testPCR))
	approved := created.Branches[0].Conditions[0].PCRValues[driftPCR]
	require.NotEmpty(t, approved)

	_, err := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(driftPCR), Auth: tpm2.PasswordAuth(nil)},
		Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: unknownImage[:]}}},
	}.Execute(f.tpm.Transport())
	require.NoError(t, err)
	live, err := readPCRs(f.tpm, "acme", "sha256", []uint{driftPCR})
	require.NoError(t, err)
	require.NotEqual(t, approved, live[driftPCR], "the uncovered PCR has drifted")

	updated, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	values := updated.Branches[0].Conditions[0].PCRValues
	predicted := sha256.Sum256(append(make([]byte, sha256.Size), registeredImage[:]...))
	assert.Equal(t, predicted[:], values[testPCR], "the covered PCR takes the predicted value")
	assert.Equal(t, approved, values[driftPCR], "the uncovered PCR keeps its approved value")
}

// TestService_UpdateBranchRefusesAnUnauthenticatedUncoveredValue proves a
// signed update carries an uncovered PCR's stored value forward only when an
// approval the policy authority signed covers it: a registry record whose
// value for the uncovered PCR was changed, with or without its digest, is
// refused, and the branch keeps its approval and values.
func TestService_UpdateBranchRefusesAnUnauthenticatedUncoveredValue(t *testing.T) {
	for _, tc := range []struct {
		name   string
		digest bool
	}{
		{"value changed", false},
		{"value and digest changed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := newSigner(t)
			f := referenceFixture(t, signer)
			f.createComposite("acme", "boot", PCRBranch("sha256", driftPCR, testPCR))
			key := f.createKey("acme", "signer", "boot", nil)

			stored, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			c := &stored.Branches[0].Conditions[0]
			c.PCRValues[driftPCR] = unknownImage[:]
			if tc.digest {
				c.PCRDigest = pcrDigest(c.PCRs, c.PCRValues)
			}
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))

			var refErr *ReferenceValuesError
			_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
			require.ErrorAs(t, err, &refErr)
			require.ErrorIs(t, err, ErrUncoveredPCRUnauthenticated)

			p, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			assert.Nil(t, p.Branches[0].Reference, "a refused update records no reference")
			assert.Equal(t, unknownImage[:], p.Branches[0].Conditions[0].PCRValues[driftPCR], "a refused update signs nothing")
			if !tc.digest {
				require.NoError(t, f.sign("acme", key), "the approval over the untouched digest still authorizes the key")
			}
		})
	}
}

// storedBranchCase is one changed stored branch: change edits the first
// branch of the record, and want is the refusal of its next signed update.
type storedBranchCase struct {
	name   string
	pcrs   []uint
	change func(b *Branch)
	want   func(t *testing.T, err error)
}

// refusedBranch requires err to refuse the stored policy boot of tenant acme
// and to name its branch-1 as invalid.
func refusedBranch(t *testing.T, err error) {
	t.Helper()
	var stored *StoredPolicyError
	require.ErrorAs(t, err, &stored)
	assert.Equal(t, "acme", stored.Scope)
	assert.Equal(t, "boot", stored.Policy)
	var branchErr *InvalidBranchError
	require.ErrorAs(t, err, &branchErr)
	assert.Equal(t, "branch-1", branchErr.Branch)
}

// TestService_UpdateBranchChecksTheStoredBranch proves a signed update checks
// the structure of the stored branch before anything is signed: a refused
// update moves no counter, records no reference and leaves the approvals.
func TestService_UpdateBranchChecksTheStoredBranch(t *testing.T) {
	uncovered := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrUncoveredPCRUnauthenticated)
	}
	tests := []storedBranchCase{
		{
			name: "selection order",
			pcrs: []uint{driftPCR, testPCR},
			change: func(b *Branch) {
				c := &b.Conditions[0]
				c.PCRs = []uint{testPCR, driftPCR}
				c.PCRValues = map[uint][]byte{testPCR: c.PCRValues[driftPCR], driftPCR: c.PCRValues[testPCR]}
			},
			want: func(t *testing.T, err error) {
				t.Helper()
				refusedBranch(t, err)
				require.ErrorIs(t, err, errStoredCondition)
			},
		},
		{
			name: "value widths",
			pcrs: []uint{driftPCR, testPCR},
			change: func(b *Branch) {
				c := &b.Conditions[0]
				joined := slices.Concat(c.PCRValues[driftPCR], c.PCRValues[testPCR])
				c.PCRValues = map[uint][]byte{driftPCR: joined[:39], testPCR: joined[39:]}
			},
			want: uncovered,
		},
		{
			name: "value of a PCR not selected",
			pcrs: []uint{driftPCR, testPCR},
			change: func(b *Branch) {
				b.Conditions[0].PCRValues[0] = unknownImage[:]
			},
			want: uncovered,
		},
		{
			name: "PCR selected twice",
			pcrs: []uint{driftPCR, testPCR},
			change: func(b *Branch) {
				b.Conditions[0].PCRs = []uint{driftPCR, driftPCR, testPCR}
			},
			want: func(t *testing.T, err error) {
				t.Helper()
				refusedBranch(t, err)
				var pcrErr *InvalidPCRError
				require.ErrorAs(t, err, &pcrErr)
				assert.Equal(t, InvalidPCRError{PCR: driftPCR, Duplicate: true}, *pcrErr)
			},
		},
		{
			name: "second pcr condition",
			pcrs: []uint{testPCR},
			change: func(b *Branch) {
				values := map[uint][]byte{driftPCR: unknownImage[:]}
				b.Conditions = append(b.Conditions, Condition{
					Type: ConditionPCR, Bank: "sha256", PCRs: []uint{driftPCR},
					PCRValues: values, PCRDigest: pcrDigest([]uint{driftPCR}, values),
				})
			},
			want: func(t *testing.T, err error) {
				t.Helper()
				refusedBranch(t, err)
				var duplicate *DuplicateConditionError
				require.ErrorAs(t, err, &duplicate)
				assert.Equal(t, ConditionPCR, duplicate.Type)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := newSigner(t)
			f := referenceFixture(t, signer)
			f.createComposite("acme", "boot", PCRBranch("sha256", tt.pcrs...))
			stored, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			tt.change(&stored.Branches[0])
			require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))
			before, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			counter := readScopeCounter(t, f, "acme")

			_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
			tt.want(t, err)

			assert.Equal(t, counter, readScopeCounter(t, f, "acme"), "a refused update moves no counter")
			after, err := f.registry.Policy(f.ctx, "acme", "boot")
			require.NoError(t, err)
			assert.Nil(t, after.Branches[0].Reference, "a refused update records no reference")
			assert.Equal(t, before.Approvals, after.Approvals, "a refused update signs nothing")
		})
	}
}

// TestService_UpdateBranchReplacesEveryCoveredValue proves a CoRIM that covers
// every PCR of the branch does not depend on the stored values it replaces.
func TestService_UpdateBranchReplacesEveryCoveredValue(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createPolicy("acme", "boot")
	stored, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	stored.Branches[0].Conditions[0].PCRValues = map[uint][]byte{driftPCR: unknownImage[:]}
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))

	updated, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, registeredImage[:]))
	require.NoError(t, err)
	predicted := sha256.Sum256(append(make([]byte, sha256.Size), registeredImage[:]...))
	assert.Equal(t, map[uint][]byte{testPCR: predicted[:]}, updated.Branches[0].Conditions[0].PCRValues)
}

// TestService_ReapproveChecksTheStoredBranch proves a re-approval checks the
// structure of every stored branch before the scope's counter moves.
func TestService_ReapproveChecksTheStoredBranch(t *testing.T) {
	f := referenceFixture(t, newSigner(t))
	f.createComposite("acme", "boot", authValueBranch())
	stored, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	stored.Branches[0].Conditions = append(stored.Branches[0].Conditions, Condition{Type: ConditionAuthValue})
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", stored))
	counter := readScopeCounter(t, f, "acme")

	_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "boot")
	refusedBranch(t, err)
	var duplicate *DuplicateConditionError
	require.ErrorAs(t, err, &duplicate)
	assert.Equal(t, ConditionAuthValue, duplicate.Type)

	assert.Equal(t, counter, readScopeCounter(t, f, "acme"), "a refused re-approval moves no counter")
	after, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Equal(t, stored.Approvals, after.Approvals, "a refused re-approval signs nothing")
}

// TestService_UpdateBranchOfARevokedBranchNeedsFullCoverage proves a revoked
// branch, which holds no approval to authenticate its stored values, is
// restored only from a CoRIM that covers every one of its PCRs.
func TestService_UpdateBranchOfARevokedBranchNeedsFullCoverage(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", PCRBranch("sha256", driftPCR, testPCR))
	key := f.createKey("acme", "signer", "boot", nil)
	_, err := f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)

	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, bootedImage[:]))
	require.ErrorIs(t, err, ErrUncoveredPCRUnauthenticated)
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked, "the branch stays revoked")
}

// TestService_UpdateBranchLegacyUnnamedRecord proves a policy stored before
// branches were named keeps its update path: the registry reads its branch
// as branch-1, and a signed update of branch-1 restores the key bound to it.
func TestService_UpdateBranchLegacyUnnamedRecord(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createPolicy("acme", "boot")
	key := f.createKey("acme", "signer", "boot", nil)

	p, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	p.Branches[0].Name = ""
	require.NoError(t, f.registry.UpdatePolicy(f.ctx, "acme", p), "write the record as a legacy one")
	legacy, err := f.registry.Policy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	assert.Equal(t, "branch-1", legacy.Branches[0].Name, "a legacy branch is read with its default name")
	listed, err := f.registry.ListPolicies(f.ctx, "acme")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "branch-1", listed[0].Branches[0].Name)

	_, err = f.svc.RevokePolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signedReference(t, signer, bootedImage[:]))
	require.NoError(t, err)
	require.NoError(t, f.sign("acme", key), "the bound key works again after the signed update")
}

// TestService_UpdateBranchNamesAnUnreferencedBank proves a signed update tells
// a CoRIM that states nothing in the branch's PCR bank, by final values or by
// components, from one that states the bank for another PCR only.
func TestService_UpdateBranchNamesAnUnreferencedBank(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	f.createComposite("acme", "boot", PCRBranch("sha384", testPCR))
	counter := readScopeCounter(t, f, "acme")
	image384 := sha512.Sum384([]byte("bootloader-v2"))

	for _, tt := range []struct {
		name  string
		value referenceValue
		want  error
	}{
		{"component of another bank", referenceValue{pcr: testPCR, alg: swid.Sha256, digest: registeredImage[:]}, ErrPCRBankNotReferenced},
		{"final value of another bank", referenceValue{pcr: testPCR, alg: swid.Sha256, digest: registeredImage[:], final: true}, ErrPCRBankNotReferenced},
		{"component of another PCR", referenceValue{pcr: driftPCR, alg: swid.Sha384, digest: image384[:]}, attestation.ErrNoReferencedPCR},
		{"final value of another PCR", referenceValue{pcr: driftPCR, alg: swid.Sha384, digest: image384[:], final: true}, attestation.ErrNoReferencedPCR},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.svc.UpdateBranch(f.ctx, "acme", "boot", "branch-1", signReference(t, signer, unsignedReferenceValue(t, tt.value)))
			var refErr *ReferenceValuesError
			require.ErrorAs(t, err, &refErr)
			require.ErrorIs(t, err, tt.want)
			assert.Equal(t, counter, readScopeCounter(t, f, "acme"), "a refused update moves no counter")
		})
	}
}

// TestService_PredictPCRsRefusesAComponentWithoutTheBank proves a CoRIM that
// states the bank for some components only keeps its own refusal.
func TestService_PredictPCRsRefusesAComponentWithoutTheBank(t *testing.T) {
	f := referenceFixture(t, newSigner(t))
	f.createComposite("acme", "boot", PCRBranch("sha384", testPCR))
	st, _, p, unlock, err := f.svc.lockPolicy(f.ctx, "acme", "boot")
	require.NoError(t, err)
	defer unlock()
	image384 := sha512.Sum384([]byte("bootloader-v2"))
	component := func(ordinal uint64, d refvalue.Digest) refvalue.ReferenceValue {
		return refvalue.ReferenceValue{
			Environment: refvalue.Environment{Index: &ordinal},
			Measurements: []refvalue.Measurement{{
				Key:     refvalue.MeasurementKey{Kind: refvalue.KeyKindUint, Uint: testPCR, String: "23"},
				Digests: []refvalue.Digest{d},
			}},
		}
	}
	_, err = f.svc.predictPCRs(st, &p.Branches[0].Conditions[0], &refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{
		component(0, refvalue.Digest{Algorithm: swid.Sha384, Value: image384[:]}),
		component(1, refvalue.Digest{Algorithm: swid.Sha256, Value: registeredImage[:]}),
	}}, true)
	require.ErrorIs(t, err, refvalue.ErrComponentDigest)
	require.NotErrorIs(t, err, ErrPCRBankNotReferenced)
}

// TestService_UpdateBranchSHA1Bank proves a revoked SHA-1 policy, which
// ReapprovePolicy refuses, stays refused by a signed update while the live
// SHA-256 bank is not in the state the CoRIM predicts.
func TestService_UpdateBranchSHA1Bank(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	_, err := f.svc.CreatePolicy(f.ctx, "acme", CreatePolicyRequest{Name: "legacy", Branches: []Branch{PCRBranch("sha1", testPCR)}})
	require.NoError(t, err)
	key := f.createKey("acme", "signer", "legacy", nil)
	_, err = f.svc.RevokePolicy(f.ctx, "acme", "legacy")
	require.NoError(t, err)
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)
	_, err = f.svc.ReapprovePolicy(f.ctx, "acme", "legacy")
	require.ErrorIs(t, err, ErrPCRConditionNeedsReference)

	var refErr *ReferenceValuesError
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "legacy", "branch-1", signedReference(t, signer, registeredImage[:]))
	require.ErrorAs(t, err, &refErr, "the platform does not run the image the CoRIM registers")
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)
}

// TestService_UpdateBranchSHA1BankNeedsSHA1Values proves a signed update
// never re-signs live SHA-1 values the CoRIM does not authenticate: the
// platform boots only the SHA-256 bank (as boot does) into the state a
// CoRIM stating only SHA-256 values predicts, and the SHA-1 branch update is
// still refused, so the revoked policy stays revoked.
func TestService_UpdateBranchSHA1BankNeedsSHA1Values(t *testing.T) {
	signer := newSigner(t)
	f := referenceFixture(t, signer)
	_, err := f.svc.CreatePolicy(f.ctx, "acme", CreatePolicyRequest{Name: "legacy", Branches: []Branch{PCRBranch("sha1", testPCR)}})
	require.NoError(t, err)
	key := f.createKey("acme", "signer", "legacy", nil)
	_, err = f.svc.RevokePolicy(f.ctx, "acme", "legacy")
	require.NoError(t, err)

	var refErr *ReferenceValuesError
	_, err = f.svc.UpdateBranch(f.ctx, "acme", "legacy", "branch-1", signedReference(t, signer, bootedImage[:]))
	require.ErrorAs(t, err, &refErr, "the CoRIM states no SHA-1 values")
	assert.Contains(t, err.Error(), "the CoRIM does not authenticate the sha1 bank")
	require.ErrorIs(t, err, ErrPCRBankNotReferenced, "the refusal names the bank the CoRIM states no digests in")
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)

	p, err := f.svc.Policy(f.ctx, "acme", "legacy")
	require.NoError(t, err)
	assert.Nil(t, p.Branches[0].Reference, "a refused update records no reference")
}

// TestService_UpdateBranchSHA1BankIsCheckedBeforePrediction proves a CoRIM of
// SHA-256 components only is refused for the bank it does not state, before
// the event log is read: a vTPM has none.
func TestService_UpdateBranchSHA1BankIsCheckedBeforePrediction(t *testing.T) {
	signer := newSigner(t)
	reads := 0
	f := newSimFixture(t, func(c *Config) {
		c.ReferenceSigner = &refvalue.VerifyOptions{PublicKey: &signer.PublicKey}
		c.EventLog = func() (*evidence.EventLog, error) {
			reads++
			return nil, errors.New("no event log")
		}
	})
	_, err := f.svc.CreatePolicy(f.ctx, "acme", CreatePolicyRequest{Name: "legacy", Branches: []Branch{PCRBranch("sha1", testPCR)}})
	require.NoError(t, err)
	scope, err := f.registry.Scope(f.ctx, "acme")
	require.NoError(t, err)

	_, err = f.svc.UpdateBranch(f.ctx, "acme", "legacy", "branch-1", signedReference(t, signer, registeredImage[:]))
	var refErr *ReferenceValuesError
	require.ErrorAs(t, err, &refErr)
	require.ErrorIs(t, err, ErrPCRBankNotReferenced)
	assert.Contains(t, err.Error(), "the CoRIM does not authenticate the sha1 bank")
	assert.Zero(t, reads, "nothing is predicted")
	counter, err := f.tpm.ReadCounter(tpm2.TPMHandle(scope.Counter))
	require.NoError(t, err)
	assert.Equal(t, scope.Epoch, counter, "a refused update moves no counter")
}
