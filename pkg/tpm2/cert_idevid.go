// Copyright (c) 2025 Jeremy Hahn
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

package tpm2

import (
	"crypto/x509"
	"errors"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
)

var (
	ErrIDevIDCertNotFound = errors.New("tpm: IDevID certificate not found")
	// ErrIAKCertNotFound reports an IAK without a certificate. An NV index
	// that a disabled hierarchy may hide is not one (IAKCertificate).
	ErrIAKCertNotFound        = errors.New("tpm: IAK certificate not found")
	ErrLAKCertNotFound        = errors.New("tpm: LAK certificate not found")
	ErrCertPublicKeyMismatch  = errors.New("tpm: certificate public key does not match TPM key")
	ErrCertStoreNotConfigured = errors.New("tpm: certificate store not configured")

	// errCertIndexUndefined reports a certificate NV index the TPM does not
	// have: it answered so while every hierarchy that could hide the index was
	// enabled (certIndexNotFound).
	errCertIndexUndefined = errors.New("tpm: certificate NV index is not defined")

	// errCertIndexHidden reports a certificate NV index the TPM does not show
	// while a hierarchy that could hide it is disabled.
	errCertIndexHidden = errors.New("tpm: certificate NV index is not defined or is hidden by a disabled hierarchy")

	// errCertIndexEnables reports that the TPM did not say which hierarchies
	// are enabled, so a certificate NV index it does not show may be hidden.
	errCertIndexEnables = errors.New("tpm: cannot tell whether the certificate NV index is hidden")

	// errStartupClearMissing reports a TPM that answers without
	// TPM_PT_STARTUP_CLEAR.
	errStartupClearMissing = errors.New("tpm: the TPM did not return TPM_PT_STARTUP_CLEAR")
)

// ProvisionIDevIDCert stores the IDevID certificate.
// If CertHandle is 0, the certificate is stored in the certificate store.
// If CertHandle is set, the certificate is stored in TPM NVRAM, under the
// Owner hierarchy authorized by hierarchyAuth: the Owner hierarchy
// authorization (the SO PIN), nil when none is set (see writeCertToNVRAM).
// The certificate store ignores hierarchyAuth.
func (tpm *TPM2) ProvisionIDevIDCert(hierarchyAuth []byte, cert *x509.Certificate) error {
	if tpm.config.IDevID == nil {
		return ErrNotConfigured
	}

	idevidAttrs, err := tpm.IDevIDAttributes()
	if err != nil {
		return err
	}

	// Validate public key matches
	if err := validateCertPublicKey(cert, idevidAttrs); err != nil {
		return err
	}

	if tpm.config.IDevID.CertHandle == 0 {
		return tpm.writeCertToStore(idevidAttrs, cert)
	}

	defer tpm.lockSessions()()
	return tpm.writeCertToNVRAM(tpm2.TPMHandle(tpm.config.IDevID.CertHandle), hierarchyAuth, cert.Raw)
}

// IDevIDCertificate retrieves the IDevID certificate.
// If CertHandle is 0, the certificate is read from the certificate store.
// If CertHandle is set, the certificate is read from TPM NVRAM.
func (tpm *TPM2) IDevIDCertificate() (*x509.Certificate, error) {
	if tpm.config.IDevID == nil {
		return nil, ErrNotConfigured
	}

	idevidAttrs, err := tpm.IDevIDAttributes()
	if err != nil {
		return nil, err
	}

	if tpm.config.IDevID.CertHandle == 0 {
		if tpm.certStore == nil {
			return nil, ErrCertStoreNotConfigured
		}
		cert, err := tpm.certStore.Get(idevidAttrs)
		if err != nil {
			if errors.Is(err, store.ErrCertNotFound) {
				return nil, ErrIDevIDCertNotFound
			}
			return nil, err
		}
		return cert, nil
	}

	defer tpm.lockSessions()()
	certDER, err := tpm.readCertFromNVRAM(tpm2.TPMHandle(tpm.config.IDevID.CertHandle))
	if err != nil {
		return nil, err
	}

	return x509.ParseCertificate(certDER)
}

// DeleteIDevIDCertificate removes the IDevID certificate.
// If CertHandle is 0, the certificate is deleted from the certificate store.
// If CertHandle is set, the NV index is undefined from TPM NVRAM under the
// owner hierarchy, authorized with hierarchyAuth (deleteCertFromNVRAM).
func (tpm *TPM2) DeleteIDevIDCertificate(hierarchyAuth []byte) error {
	if tpm.config.IDevID == nil {
		return ErrNotConfigured
	}

	if tpm.config.IDevID.CertHandle == 0 {
		if tpm.certStore == nil {
			return ErrCertStoreNotConfigured
		}
		idevidAttrs, err := tpm.IDevIDAttributes()
		if err != nil {
			return err
		}
		return tpm.certStore.Delete(idevidAttrs)
	}

	defer tpm.lockSessions()()
	return tpm.deleteCertFromNVRAM(tpm2.TPMHandle(tpm.config.IDevID.CertHandle), hierarchyAuth)
}

// ProvisionIAKCert stores the IAK certificate.
// If CertHandle is 0, the certificate is stored in the certificate store.
// If CertHandle is set, the certificate is stored in TPM NVRAM, under the
// Owner hierarchy authorized by hierarchyAuth: the Owner hierarchy
// authorization (the SO PIN), nil when none is set (see writeCertToNVRAM).
// The certificate store ignores hierarchyAuth.
func (tpm *TPM2) ProvisionIAKCert(hierarchyAuth []byte, cert *x509.Certificate) error {
	if tpm.config.IAK == nil {
		return ErrNotConfigured
	}

	iakAttrs, err := tpm.IAKAttributes()
	if err != nil {
		return err
	}

	// Validate public key matches
	if err := validateCertPublicKey(cert, iakAttrs); err != nil {
		return err
	}

	if tpm.config.IAK.CertHandle == 0 {
		return tpm.writeCertToStore(iakAttrs, cert)
	}

	defer tpm.lockSessions()()
	return tpm.writeCertToNVRAM(tpm2.TPMHandle(tpm.config.IAK.CertHandle), hierarchyAuth, cert.Raw)
}

// IAKCertificate retrieves the IAK certificate.
// If CertHandle is 0, the certificate is read from the certificate store.
// If CertHandle is set, the certificate is read from TPM NVRAM.
// ErrIAKCertNotFound says that the IAK has no certificate: the store holds
// none, or the NV index is not defined. Every other error is a lookup that
// failed, and so is an NV index the TPM does not show while shEnable or
// phEnableNV is CLEAR: a disabled hierarchy may hide it.
func (tpm *TPM2) IAKCertificate() (*x509.Certificate, error) {
	if tpm.config.IAK == nil {
		return nil, ErrNotConfigured
	}

	iakAttrs, err := tpm.IAKAttributes()
	if err != nil {
		return nil, err
	}

	if tpm.config.IAK.CertHandle == 0 {
		if tpm.certStore == nil {
			return nil, ErrCertStoreNotConfigured
		}
		cert, err := tpm.certStore.Get(iakAttrs)
		if err != nil {
			if errors.Is(err, store.ErrCertNotFound) {
				return nil, ErrIAKCertNotFound
			}
			return nil, err
		}
		return cert, nil
	}

	defer tpm.lockSessions()()
	certDER, err := tpm.readCertFromNVRAM(tpm2.TPMHandle(tpm.config.IAK.CertHandle))
	if errors.Is(err, errCertIndexUndefined) {
		return nil, &errs.Joined{Lead: ErrIAKCertNotFound, Cause: err}
	}
	if err != nil {
		return nil, err
	}

	return x509.ParseCertificate(certDER)
}

// DeleteIAKCertificate removes the IAK certificate.
// If CertHandle is 0, the certificate is deleted from the certificate store.
// If CertHandle is set, the NV index is undefined from TPM NVRAM under the
// owner hierarchy, authorized with hierarchyAuth (deleteCertFromNVRAM).
func (tpm *TPM2) DeleteIAKCertificate(hierarchyAuth []byte) error {
	if tpm.config.IAK == nil {
		return ErrNotConfigured
	}

	if tpm.config.IAK.CertHandle == 0 {
		if tpm.certStore == nil {
			return ErrCertStoreNotConfigured
		}
		iakAttrs, err := tpm.IAKAttributes()
		if err != nil {
			return err
		}
		return tpm.certStore.Delete(iakAttrs)
	}

	defer tpm.lockSessions()()
	return tpm.deleteCertFromNVRAM(tpm2.TPMHandle(tpm.config.IAK.CertHandle), hierarchyAuth)
}

// ProvisionLAKCert stores the Local Attestation Key certificate (go-xkms#715).
// If CertHandle is 0, the certificate is stored in the certificate store.
// If CertHandle is set, the certificate is stored in TPM NVRAM, under the
// Owner hierarchy authorized by hierarchyAuth: the Owner hierarchy
// authorization (the SO PIN), nil when none is set (see writeCertToNVRAM).
// The certificate store ignores hierarchyAuth.
func (tpm *TPM2) ProvisionLAKCert(hierarchyAuth []byte, cert *x509.Certificate) error {
	if tpm.config.LAK == nil {
		return ErrNotConfigured
	}

	lakAttrs, err := tpm.LAKAttributes()
	if err != nil {
		return err
	}

	// Validate public key matches
	if err := validateCertPublicKey(cert, lakAttrs); err != nil {
		return err
	}

	if tpm.config.LAK.CertHandle == 0 {
		return tpm.writeCertToStore(lakAttrs, cert)
	}

	defer tpm.lockSessions()()
	return tpm.writeCertToNVRAM(tpm2.TPMHandle(tpm.config.LAK.CertHandle), hierarchyAuth, cert.Raw)
}

// LAKCertificate retrieves the Local Attestation Key certificate.
// If CertHandle is 0, the certificate is read from the certificate store.
// If CertHandle is set, the certificate is read from TPM NVRAM.
func (tpm *TPM2) LAKCertificate() (*x509.Certificate, error) {
	if tpm.config.LAK == nil {
		return nil, ErrNotConfigured
	}

	lakAttrs, err := tpm.LAKAttributes()
	if err != nil {
		return nil, err
	}

	if tpm.config.LAK.CertHandle == 0 {
		if tpm.certStore == nil {
			return nil, ErrCertStoreNotConfigured
		}
		cert, err := tpm.certStore.Get(lakAttrs)
		if err != nil {
			if errors.Is(err, store.ErrCertNotFound) {
				return nil, ErrLAKCertNotFound
			}
			return nil, err
		}
		return cert, nil
	}

	defer tpm.lockSessions()()
	certDER, err := tpm.readCertFromNVRAM(tpm2.TPMHandle(tpm.config.LAK.CertHandle))
	if err != nil {
		return nil, err
	}

	return x509.ParseCertificate(certDER)
}

// DeleteLAKCertificate removes the Local Attestation Key certificate.
// If CertHandle is 0, the certificate is deleted from the certificate store.
// If CertHandle is set, the NV index is undefined from TPM NVRAM under the
// owner hierarchy, authorized with hierarchyAuth (deleteCertFromNVRAM).
func (tpm *TPM2) DeleteLAKCertificate(hierarchyAuth []byte) error {
	if tpm.config.LAK == nil {
		return ErrNotConfigured
	}

	if tpm.config.LAK.CertHandle == 0 {
		if tpm.certStore == nil {
			return ErrCertStoreNotConfigured
		}
		lakAttrs, err := tpm.LAKAttributes()
		if err != nil {
			return err
		}
		return tpm.certStore.Delete(lakAttrs)
	}

	defer tpm.lockSessions()()
	return tpm.deleteCertFromNVRAM(tpm2.TPMHandle(tpm.config.LAK.CertHandle), hierarchyAuth)
}
