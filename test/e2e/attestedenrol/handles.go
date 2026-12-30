// Copyright (c) 2025 Automate The Things, LLC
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
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"

	xkmstpm "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

var errForeignKey = errors.New("a persistent handle this program needs holds another key, which it does not evict")

func foreignKey(handle tpm2.TPMHandle, want string) error {
	return fmt.Errorf("%w: handle 0x%08x, wanted for the %s", errForeignKey, uint32(handle), want)
}

// readSlot returns the name and the public area of the key at a persistent
// handle, and false when the handle is free.
func readSlot(tpm xkmssdk.TrustedPlatformModule, handle tpm2.TPMHandle) (tpm2.TPM2BName, tpm2.TPMTPublic, bool, error) {
	name, public, err := tpm.ReadHandle(handle)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return name, public, false, nil
	}
	if err != nil {
		return name, public, false, fmt.Errorf("read handle 0x%08x: %w", uint32(handle), err)
	}
	return name, public, true, nil
}

// A key of the TPM that decrypts for the TPM alone is a storage key, which
// the EK and the SRK are. The IAK is a restricted RSA signing key.
func isStorageKey(public *tpm2.TPMTPublic) bool {
	a := public.ObjectAttributes
	return a.Restricted && a.Decrypt && !a.SignEncrypt
}

func isAttestationKey(public *tpm2.TPMTPublic) bool {
	a := public.ObjectAttributes
	return public.Type == tpm2.TPMAlgRSA && a.Restricted && a.SignEncrypt && !a.Decrypt
}

// ensureIdentityKeys creates those of the EK, SRK and IAK the TPM does not
// hold, and refuses a handle that holds a key of another kind. All three
// handles are read before the first key is made, so a refusal leaves the TPM
// as it was. It is not the library's Provision, which clears the TPM first.
func ensureIdentityKeys(tpm xkmssdk.TrustedPlatformModule, cfg *xkmssdk.TPMConfig) error {
	slots := []struct {
		name   string
		handle uint32
		usable func(*tpm2.TPMTPublic) bool
	}{
		{"endorsement key", cfg.EK.Handle, isStorageKey},
		{"storage root key", cfg.SSRK.Handle, isStorageKey},
		{"attestation key (IAK)", cfg.IAK.Handle, isAttestationKey},
	}
	var present [3]bool
	for i, slot := range slots {
		handle := tpm2.TPMHandle(slot.handle)
		_, public, held, err := readSlot(tpm, handle)
		if err != nil {
			return err
		}
		if held && !slot.usable(&public) {
			return foreignKey(handle, slot.name)
		}
		present[i] = held
	}

	if !present[0] {
		attrs, err := xkmssdk.EKAttributesFromConfig(*cfg.EK, nil, nil)
		if err != nil {
			return err
		}
		if err := tpm.CreateEK(attrs); err != nil {
			return err
		}
	}
	// CreateEK leaves the module's own view of the EK empty; this reads it
	// back from the TPM.
	ek, err := tpm.EKAttributes()
	if err != nil {
		return err
	}
	if !present[1] {
		srk, err := xkmssdk.SRKAttributesFromConfig(*cfg.SSRK)
		if err != nil {
			return err
		}
		srk.Parent = ek
		if err := tpm.CreateSRK(srk); err != nil {
			return err
		}
	}
	if !present[2] {
		if _, err := tpm.CreateIAK(ek, nil); err != nil {
			return err
		}
	}
	return nil
}

// checkIDevIDSlot refuses an IDevID handle that holds any key but this TPM's
// IDevID. The library evicts what it finds there and stores the IDevID anew.
// The IDevID is a primary key, so the TPM derives the same one each time, and
// a run after the first finds its own key.
func checkIDevIDSlot(tpm xkmssdk.TrustedPlatformModule, cfg *xkmssdk.TPMConfig) (err error) {
	handle := tpm2.TPMHandle(cfg.IDevID.Handle)
	held, _, occupied, err := readSlot(tpm, handle)
	if err != nil || !occupied {
		return err
	}

	template, err := xkmstpm.DevIDTemplateSpec{
		Kind:         xkmstpm.DevIDKeySigning,
		Algorithm:    x509.RSA, // cfg.IDevID.KeyAlgorithm, set by tpmConfig
		DeviceString: cfg.DeviceString,
	}.Template()
	if err != nil {
		return err
	}
	policy, err := xkmstpm.DevIDKeyPolicyDigest(xkmstpm.DevIDKeySigning, template.NameAlg)
	if err != nil {
		return err
	}
	template.AuthPolicy = tpm2.TPM2BDigest{Buffer: policy}
	own, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(template),
	}.Execute(tpm.Transport())
	if err != nil {
		return fmt.Errorf("derive the IDevID to compare with handle 0x%08x: %w", uint32(handle), err)
	}
	defer func() {
		_, flushErr := tpm2.FlushContext{FlushHandle: own.ObjectHandle}.Execute(tpm.Transport())
		err = errors.Join(err, flushErr)
	}()
	if !bytes.Equal(own.Name.Buffer, held.Buffer) {
		return foreignKey(handle, "device identity key (IDevID)")
	}
	return nil
}
