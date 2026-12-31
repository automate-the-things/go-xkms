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
	"github.com/jeremyhahn/go-xkms/pkg/types"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

var (
	errForeignKey   = errors.New("a persistent handle this program needs holds another key, which it does not evict")
	errNoDevIDAdmin = errors.New("the TPM module opens no session that certifies an IDevID")
)

// rcFreeHandle is TPM_RC_VALUE for the first handle of a command, the answer
// of some TPMs to reading a persistent handle that holds nothing.
const rcFreeHandle = tpm2.TPMRC(0x184)

func foreignKey(handle tpm2.TPMHandle, want string) error {
	return fmt.Errorf("%w: handle 0x%08x, wanted for the %s", errForeignKey, uint32(handle), want)
}

// readSlot returns the name of the key at a persistent handle, and false when
// the handle is free.
func readSlot(tpm xkmssdk.TrustedPlatformModule, handle tpm2.TPMHandle) (tpm2.TPM2BName, bool, error) {
	name, _, err := tpm.ReadHandle(handle)
	// rcFreeHandle matches by equality: TPM_RC_VALUE for a parameter or for
	// another handle stays an error.
	if errors.Is(err, tpm2.TPMRCHandle) || errors.Is(err, rcFreeHandle) {
		return name, false, nil
	}
	if err != nil {
		return name, false, fmt.Errorf("read handle 0x%08x: %w", uint32(handle), err)
	}
	return name, true, nil
}

// withPrimary derives the primary key of a template, hands it to use and
// flushes it. A TPM derives the same key from the same hierarchy and template
// each time, so its name tells this TPM's own key from every other.
func withPrimary(tpm xkmssdk.TrustedPlatformModule, hierarchy tpm2.TPMHandle, template tpm2.TPMTPublic,
	use func(*tpm2.CreatePrimaryResponse) error) (err error) {
	key, err := tpm2.CreatePrimary{
		PrimaryHandle: hierarchy,
		InPublic:      tpm2.New2B(template),
	}.Execute(tpm.Transport())
	if err != nil {
		return fmt.Errorf("derive the primary key: %w", err)
	}
	defer func() {
		_, flushErr := tpm2.FlushContext{FlushHandle: key.ObjectHandle}.Execute(tpm.Transport())
		err = errors.Join(err, flushErr)
	}()
	return use(key)
}

// keySlot is a persistent handle and the primary key that belongs there.
type keySlot struct {
	name      string
	handle    tpm2.TPMHandle
	hierarchy tpm2.TPMHandle
	template  tpm2.TPMTPublic
}

// check reports whether the handle holds the slot's key. A free handle does
// not, and one that holds any other key is an error.
func (s *keySlot) check(tpm xkmssdk.TrustedPlatformModule) (bool, error) {
	held, occupied, err := readSlot(tpm, s.handle)
	if err != nil || !occupied {
		return false, err
	}
	err = withPrimary(tpm, s.hierarchy, s.template, func(own *tpm2.CreatePrimaryResponse) error {
		return s.compare(held, own)
	})
	return err == nil, err
}

func (s *keySlot) compare(held tpm2.TPM2BName, own *tpm2.CreatePrimaryResponse) error {
	if !bytes.Equal(own.Name.Buffer, held.Buffer) {
		return foreignKey(s.handle, s.name)
	}
	return nil
}

// devIDTemplate is the template the library derives an IAK or IDevID from:
// the TCG template of the key and the key policy of its kind.
func devIDTemplate(spec xkmstpm.DevIDTemplateSpec) (tpm2.TPMTPublic, error) {
	template, err := spec.Template()
	if err != nil {
		return template, err
	}
	policy, err := xkmstpm.DevIDKeyPolicyDigest(spec.Kind, template.NameAlg)
	if err != nil {
		return template, err
	}
	template.AuthPolicy = tpm2.TPM2BDigest{Buffer: policy}
	return template, nil
}

// iakSlot follows the library's CreateIAK for the RSA-PSS key of
// DefaultTPMConfig: the bank of the platform PCRs gives the name algorithm.
func iakSlot(cfg *xkmssdk.TPMConfig) (*keySlot, error) {
	nameAlg, err := xkmstpm.ParsePCRBankAlgID(cfg.PlatformPCRBank)
	if err != nil {
		return nil, err
	}
	template, err := devIDTemplate(xkmstpm.DevIDTemplateSpec{
		Kind:         xkmstpm.DevIDKeyAttestation,
		Algorithm:    x509.RSA,
		NameAlg:      nameAlg,
		Scheme:       tpm2.TPMAlgRSAPSS,
		DeviceString: cfg.DeviceString,
	})
	return &keySlot{"attestation key (IAK)", tpm2.TPMHandle(cfg.IAK.Handle), tpm2.TPMRHEndorsement, template}, err
}

func idevidSlot(cfg *xkmssdk.TPMConfig) (*keySlot, error) {
	template, err := devIDTemplate(xkmstpm.DevIDTemplateSpec{
		Kind:         xkmstpm.DevIDKeySigning,
		Algorithm:    x509.RSA, // cfg.IDevID.KeyAlgorithm, set by tpmConfig
		DeviceString: cfg.DeviceString,
	})
	return &keySlot{"device identity key (IDevID)", tpm2.TPMHandle(cfg.IDevID.Handle), tpm2.TPMRHEndorsement, template}, err
}

// ensureIdentityKeys creates those of the EK, SRK and IAK the TPM does not
// hold, and refuses a handle that holds any key but this TPM's own. All three
// handles are checked before the first key is made, so a refusal leaves the
// TPM as it was. It is not the library's Provision, which clears the TPM first.
func ensureIdentityKeys(tpm xkmssdk.TrustedPlatformModule, cfg *xkmssdk.TPMConfig) error {
	ekAttrs, err := xkmssdk.EKAttributesFromConfig(*cfg.EK, nil, nil)
	if err != nil {
		return err
	}
	srkAttrs, err := xkmssdk.SRKAttributesFromConfig(*cfg.SSRK)
	if err != nil {
		return err
	}
	iak, err := iakSlot(cfg)
	if err != nil {
		return err
	}
	slots := [3]*keySlot{
		{"endorsement key", tpm2.TPMHandle(cfg.EK.Handle), tpm2.TPMRHEndorsement, ekAttrs.TPMAttributes.Template},
		{"storage root key", tpm2.TPMHandle(cfg.SSRK.Handle), srkAttrs.TPMAttributes.Hierarchy, srkAttrs.TPMAttributes.Template},
		iak,
	}
	var present [3]bool
	for i, slot := range slots {
		if present[i], err = slot.check(tpm); err != nil {
			return err
		}
	}

	if !present[0] {
		if err := tpm.CreateEK(ekAttrs); err != nil {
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
		srkAttrs.Parent = ek
		if err := tpm.CreateSRK(srkAttrs); err != nil {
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
// IDevID, before an order is made. CreateIDevID checks again for itself.
func checkIDevIDSlot(tpm xkmssdk.TrustedPlatformModule, cfg *xkmssdk.TPMConfig) error {
	slot, err := idevidSlot(cfg)
	if err != nil {
		return err
	}
	_, err = slot.check(tpm)
	return err
}

// keepingTPM is the library's TPM with a CreateIDevID that evicts nothing.
// The library's own evicts whatever key the handle holds at that moment.
type keepingTPM struct {
	xkmssdk.TrustedPlatformModule
}

// CreateIDevID makes the TCG-CSR of the IDevID, as the library does. It keeps
// the IDevID the handle holds and refuses any other key there. A key that
// takes the free handle before the IDevID does makes the TPM refuse the
// IDevID, as TPM2_EvictControl does not replace a persistent key.
func (t *keepingTPM) CreateIDevID(akAttrs *types.KeyAttributes, ekCert *x509.Certificate, qualifyingData []byte) (
	*types.KeyAttributes, *xkmstpm.TCG_CSR_IDEVID, error) {
	if akAttrs == nil || akAttrs.TPMAttributes == nil {
		return nil, nil, xkmstpm.ErrInvalidAKAttributes
	}
	slot, err := idevidSlot(t.Config())
	if err != nil {
		return nil, nil, err
	}
	var certified *tpm2.CertifyResponse
	err = withPrimary(t, slot.hierarchy, slot.template, func(own *tpm2.CreatePrimaryResponse) error {
		if err := slot.persist(t, own); err != nil {
			return err
		}
		certified, err = t.certifyIDevID(own, akAttrs, qualifyingData)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	signature, err := certified.Signature.Signature.RSAPSS() // the IAK's scheme, see iakSlot
	if err != nil {
		return nil, nil, err
	}

	attrs, err := t.IDevIDAttributes()
	if err != nil {
		return nil, nil, err
	}
	attrs.Parent = akAttrs.Parent
	attrs.TPMAttributes.CertifyInfo = certified.CertifyInfo.Bytes()
	attrs.TPMAttributes.Signature = signature.Sig.Buffer
	csr, err := t.CreateTCG_CSR_IDEVID(ekCert, akAttrs, attrs)
	if err != nil {
		return nil, nil, err
	}
	return attrs, &csr, nil
}

// persist puts the derived key at the slot's handle, unless it is there.
func (s *keySlot) persist(tpm xkmssdk.TrustedPlatformModule, own *tpm2.CreatePrimaryResponse) error {
	held, occupied, err := readSlot(tpm, s.handle)
	if err != nil {
		return err
	}
	if occupied {
		return s.compare(held, own)
	}
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: own.ObjectHandle, Name: own.Name},
		PersistentHandle: s.handle,
	}.Execute(tpm.Transport())
	if err != nil {
		return fmt.Errorf("persist the %s at handle 0x%08x: %w", s.name, uint32(s.handle), err)
	}
	return nil
}

// certifyIDevID has the IAK certify the IDevID. The key policy of the IDevID
// allows that in a session of the endorsement hierarchy alone, whose
// authorization is empty here like that of the IAK: tpmConfig sets neither.
func (t *keepingTPM) certifyIDevID(own *tpm2.CreatePrimaryResponse, akAttrs *types.KeyAttributes, qualifyingData []byte) (
	_ *tpm2.CertifyResponse, err error) {
	administrator, ok := t.TrustedPlatformModule.(interface {
		DevIDAdminSession(xkmstpm.DevIDKeyKind, tpm2.TPMAlgID, tpm2.TPMCC, []byte) (tpm2.Session, func() error, error)
	})
	if !ok {
		return nil, errNoDevIDAdmin
	}
	public, err := own.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	session, closeSession, err := administrator.DevIDAdminSession(
		xkmstpm.DevIDKeySigning, public.NameAlg, tpm2.TPMCCCertify, nil)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, closeSession()) }()
	return tpm2.Certify{
		ObjectHandle: tpm2.AuthHandle{Handle: own.ObjectHandle, Name: own.Name, Auth: session},
		SignHandle: tpm2.AuthHandle{
			Handle: akAttrs.TPMAttributes.Handle,
			Name:   akAttrs.TPMAttributes.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		QualifyingData: tpm2.TPM2BData{Buffer: qualifyingData},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(t.Transport())
}
