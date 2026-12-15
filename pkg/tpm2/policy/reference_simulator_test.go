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
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/go-cose"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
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
	class := comid.NewClassOID("1.3.6.1.4.1.29377.200.1").SetIndex(0)
	m, err := comid.NewMeasurement(uint64(testPCR), comid.UintType)
	require.NoError(t, err)
	m.AddDigest(swid.Sha256, image)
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
	meta, err := corim.NewMeta().SetSigner("Example Reference Value Provider", nil).ToCBOR()
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Payload = unsignedReference(t, image)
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
	require.ErrorIs(t, f.sign("acme", key), ErrPolicyRevoked)

	p, err := f.svc.Policy(f.ctx, "acme", "legacy")
	require.NoError(t, err)
	assert.Nil(t, p.Branches[0].Reference, "a refused update records no reference")
}
