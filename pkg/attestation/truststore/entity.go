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

package truststore

import "time"

// TrustCertEntity is the DAO entity representation of a trusted certificate.
// It implements the go-qrdb Entity interface for persistent storage.
type TrustCertEntity struct {
	ID          uint64    `json:"id"`
	Fingerprint string    `json:"fingerprint" index:"unique"`
	Purpose     string    `json:"purpose" index:"true"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Algorithm   string    `json:"algorithm"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	PEM         string    `json:"pem"`
	Source      string    `json:"source"`
	AddedAt     time.Time `json:"added_at"`
	// ConfigSeeded records that the attestation config file lists this
	// root, whatever Source first added it: removing it leaves a tombstone
	// so the next config import does not add it back.
	// omitempty keeps an unset flag out of the stored bytes, so a record
	// written before the field existed still matches its marshalled form in
	// the DAO's CompareAndSwap.
	ConfigSeeded bool `json:"config_seeded,omitempty"`
	// Removed marks a removed config root's tombstone. Only Delete sets
	// it; no import option reaches it.
	Removed bool `json:"removed,omitempty"`
}

// EntityID returns the entity's unique identifier.
func (e *TrustCertEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *TrustCertEntity) SetEntityID(id uint64) { e.ID = id }

// TrustCertEntityFromMetadata creates a TrustCertEntity from CertMetadata
// and the PEM-encoded certificate data.
func TrustCertEntityFromMetadata(meta *CertMetadata, pemData string) *TrustCertEntity {
	return &TrustCertEntity{
		Fingerprint: meta.Fingerprint,
		Purpose:     string(meta.Purpose),
		Subject:     meta.Subject,
		Issuer:      meta.Issuer,
		Algorithm:   meta.Algorithm,
		NotBefore:   meta.NotBefore,
		NotAfter:    meta.NotAfter,
		PEM:         pemData,
		Source:      meta.Source,
		AddedAt:     meta.AddedAt,
	}
}
