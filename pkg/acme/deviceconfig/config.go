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

package deviceconfig

import (
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"net"
	"reflect"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// macLength is the length of an EUI-48 hardware address.
const macLength = 6

// DeviceConfiguration is a configuration an operator pre-defines for one
// device of one tenant. The device is named by its MAC and its TPM
// endorsement key, given either as the PKIX DER public key or as the
// SHA-256 of that DER.
// MaxTemplateSize bounds a configuration template. Validate refuses a
// larger one, and the client downloads up to this size, so every template
// the store accepts can be downloaded.
const MaxTemplateSize = 4 << 20

type DeviceConfiguration struct {
	// NumericID is the entity ID; when zero it is derived from the tenant,
	// the MAC and the EK digest.
	NumericID uint64 `json:"numericId" yaml:"numericId"`

	// TenantID is the tenant that owns this configuration.
	TenantID string `json:"tenantId" yaml:"tenantId" index:"true"`

	// MAC is the device's hardware address; Validate normalizes it to
	// lower-case colon form (aa:bb:cc:dd:ee:ff).
	MAC string `json:"mac" yaml:"mac"`

	// EKPublicKey is the endorsement key in PKIX DER. Exactly one of
	// EKPublicKey and EKDigest is set.
	EKPublicKey []byte `json:"ekPublicKey,omitempty" yaml:"ekPublicKey,omitempty"`

	// EKDigest is the SHA-256 of the endorsement key's PKIX DER.
	EKDigest []byte `json:"ekDigest,omitempty" yaml:"ekDigest,omitempty"`

	// Template is the configuration the device downloads.
	Template []byte `json:"template,omitempty" yaml:"template,omitempty"`
}

// NormalizeMAC parses a 48-bit hardware address written with colons,
// hyphens, dots or no separators, in either case, and returns it in
// lower-case colon form.
func NormalizeMAC(s string) (string, error) {
	if len(s) == 2*macLength {
		raw, err := hex.DecodeString(s)
		if err != nil {
			return "", ErrInvalidMAC
		}
		return net.HardwareAddr(raw).String(), nil
	}
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != macLength {
		return "", ErrInvalidMAC
	}
	return mac.String(), nil
}

// ParseMAC parses a device's hardware address with the same rules as
// NormalizeMAC (EUI-48 only; colons, hyphens, dots or no separators, either
// case), so every entry point names a device by the address the store keys
// it by.
func ParseMAC(s string) (net.HardwareAddr, error) {
	normalized, err := NormalizeMAC(s)
	if err != nil {
		return nil, err
	}
	return net.ParseMAC(normalized)
}

// ProblemTypeNoConfiguration is the ACME problem type a server answers a
// device-configuration request with when the tenant defined no
// configuration for the device: it is the only answer that sends a device
// to endorse-01. Any other answer, a 404 included, is an error.
const ProblemTypeNoConfiguration = "urn:go-xkms:acme:error:noDeviceConfiguration"

// Validate checks the configuration and normalizes its MAC.
func (c *DeviceConfiguration) Validate() error {
	if c.TenantID == "" {
		return ErrTenantRequired
	}
	if len(c.Template) > MaxTemplateSize {
		return ErrTemplateTooLarge
	}
	mac, err := NormalizeMAC(c.MAC)
	if err != nil {
		return err
	}
	switch {
	case len(c.EKPublicKey) == 0 && len(c.EKDigest) == 0:
		return ErrEKRequired
	case len(c.EKPublicKey) != 0 && len(c.EKDigest) != 0:
		return ErrEKAmbiguous
	case len(c.EKDigest) != 0 && len(c.EKDigest) != sha256.Size:
		return ErrInvalidEKDigest
	case len(c.EKPublicKey) != 0:
		if _, err := x509.ParsePKIXPublicKey(c.EKPublicKey); err != nil {
			return ErrInvalidEKPublicKey
		}
	}
	c.MAC = mac
	return nil
}

// ekDigest returns the SHA-256 of the EK's PKIX DER, from whichever form
// the configuration holds, or nil when it holds neither.
func (c *DeviceConfiguration) ekDigest() []byte {
	if len(c.EKDigest) != 0 {
		return c.EKDigest
	}
	if len(c.EKPublicKey) != 0 {
		sum := sha256.Sum256(c.EKPublicKey)
		return sum[:]
	}
	return nil
}

// Matches reports whether ekPub and mac name the device this
// configuration is for: the SHA-256 of ekPub's PKIX DER equals the stored
// digest (or the digest of the stored key) and mac equals the stored MAC.
// The digests are compared in constant time.
func (c *DeviceConfiguration) Matches(ekPub crypto.PublicKey, mac net.HardwareAddr) bool {
	if ekPub == nil || len(mac) != macLength {
		return false
	}
	stored, err := NormalizeMAC(c.MAC)
	if err != nil || stored != mac.String() {
		return false
	}
	want := c.ekDigest()
	if len(want) != sha256.Size {
		return false
	}
	got, err := DigestEK(ekPub)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(want, got) == 1
}

// DigestEK returns the SHA-256 of ekPub's PKIX DER.
func DigestEK(ekPub crypto.PublicKey) ([]byte, error) {
	if isNilKey(ekPub) {
		return nil, ErrInvalidEKPublicKey
	}
	der, err := x509.MarshalPKIXPublicKey(ekPub)
	if err != nil {
		return nil, ErrInvalidEKPublicKey
	}
	sum := sha256.Sum256(der)
	return sum[:], nil
}

// isNilKey reports whether ekPub is nil or a typed nil pointer held in the
// interface, which x509.MarshalPKIXPublicKey would dereference.
func isNilKey(ekPub crypto.PublicKey) bool {
	if ekPub == nil {
		return true
	}
	v := reflect.ValueOf(ekPub)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// naturalKey names the device within the store: tenant, MAC and EK digest.
func naturalKey(tenantID, mac string, ekDigest []byte) string {
	return tenantID + "|" + mac + "|" + hex.EncodeToString(ekDigest)
}

// naturalID returns the entity ID of the tenant, the canonical form of the
// MAC and the EK digest, and false when one of them is missing or the MAC
// is malformed. EntityID and Store.Put both derive the ID here, so an ID
// read before Put names the record Put stores.
func (c *DeviceConfiguration) naturalID() (uint64, bool) {
	digest := c.ekDigest()
	if digest == nil || c.TenantID == "" {
		return 0, false
	}
	mac, err := NormalizeMAC(c.MAC)
	if err != nil {
		return 0, false
	}
	return entities.StringToEntityID(naturalKey(c.TenantID, mac, digest)), true
}

// EntityID returns the entity ID, deriving it from the tenant, the
// canonical MAC and the EK digest when it is not set.
func (c *DeviceConfiguration) EntityID() uint64 {
	if c.NumericID == 0 {
		if id, ok := c.naturalID(); ok {
			c.NumericID = id
		}
	}
	return c.NumericID
}

// SetEntityID sets the entity ID.
func (c *DeviceConfiguration) SetEntityID(id uint64) {
	c.NumericID = id
}
