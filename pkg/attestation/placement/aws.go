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

package placement

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"time"
)

const (
	// awsRegionHeader is the PEM header that names a certificate's region.
	awsRegionHeader = "Region"
	// pemCertificate is the PEM type of a certificate.
	pemCertificate = "CERTIFICATE"
)

// verifyAWS checks an EC2 instance identity document: JSON with a detached
// RSA PKCS #1 v1.5 signature over the SHA-256 digest of its bytes, made with
// the key of the region it names. The document answers no nonce, so the
// nonce is not read.
func verifyAWS(doc Document, _ []byte, set keySet, now time.Time) (Claims, error) {
	if len(doc.Signature) == 0 {
		return Claims{}, fmt.Errorf("%w: an AWS document needs its detached signature", ErrMalformed)
	}
	// A map, because a struct field would also match a name in other case.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(doc.Document, &members); err != nil {
		return Claims{}, fmt.Errorf("%w: AWS document: %w", ErrMalformed, err)
	}
	// Until the signature is checked, the region only selects the
	// certificate it is checked against.
	region, err := awsMember(members, "region")
	if err != nil {
		return Claims{}, err
	}
	if region == "" {
		return Claims{}, fmt.Errorf("%w: AWS document names no region", ErrMalformed)
	}
	key, err := awsRegionKey(set, region, now)
	if err != nil {
		return Claims{}, err
	}
	digest := sha256.Sum256(doc.Document)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], doc.Signature); err != nil {
		return Claims{}, fmt.Errorf("%w: AWS document of region %q: %w", ErrForged, region, err)
	}
	zone, err := awsMember(members, "availabilityZone")
	if err != nil {
		return Claims{}, err
	}
	return Claims{InfrastructureProvider: ProviderAWS, Region: region, Zone: zone}, nil
}

// awsMember returns the string member name of a document, and an empty string
// when the document does not state it or states null.
func awsMember(members map[string]json.RawMessage, name string) (string, error) {
	raw, ok := members[name]
	if !ok {
		return "", nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("%w: AWS document member %s: %w", ErrMalformed, name, err)
	}
	return value, nil
}

// awsRegionKey returns the key of region's certificate in set, or
// ErrKeysUnavailable when set has none for the region or now is outside its
// validity.
func awsRegionKey(set keySet, region string, now time.Time) (*rsa.PublicKey, error) {
	cert, ok := set.regions[region]
	if !ok {
		return nil, fmt.Errorf("%w: aws: no certificate of region %q", ErrKeysUnavailable, region)
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, fmt.Errorf("%w: aws: the certificate of region %q is valid from %s to %s", ErrKeysUnavailable, region,
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: aws: the certificate of region %q has no RSA key", ErrKeysUnavailable, region)
	}
	return key, nil
}

// parseAWSCertificates reads PEM certificates that each name their region in
// a Region header. Unlike a key set the provider publishes as one file, an
// operator puts this one together, so anything in it that cannot be used
// refuses the whole set.
func parseAWSCertificates(published []byte) (keySet, error) {
	set := keySet{regions: make(map[string]*x509.Certificate)}
	rest := bytes.TrimSpace(published)
	for len(rest) > 0 {
		// pem.Decode passes over what it cannot read, so each block is
		// decoded alone, up to its end line.
		end := []byte("-----END " + pemCertificate + "-----")
		one, after, found := bytes.Cut(rest, end)
		if !found {
			return keySet{}, fmt.Errorf("%w: text that is not a PEM certificate", ErrMalformed)
		}
		region, cert, err := parseAWSCertificate(append(bytes.Clone(one), end...))
		if err != nil {
			return keySet{}, err
		}
		if _, dup := set.regions[region]; dup {
			return keySet{}, fmt.Errorf("%w: two certificates of region %q", ErrMalformed, region)
		}
		set.regions[region] = cert
		rest = bytes.TrimSpace(after)
	}
	if len(set.regions) == 0 {
		return keySet{}, fmt.Errorf("%w: no certificate", ErrMalformed)
	}
	return set, nil
}

// parseAWSCertificate reads one PEM block and returns the region it names and
// its certificate, which has to hold an RSA key of at least minRSABits.
func parseAWSCertificate(text []byte) (string, *x509.Certificate, error) {
	begin := []byte("-----BEGIN ")
	block, _ := pem.Decode(text)
	if block == nil || block.Type != pemCertificate || !bytes.HasPrefix(text, begin) || bytes.Count(text, begin) != 1 {
		return "", nil, fmt.Errorf("%w: text that is not a PEM certificate", ErrMalformed)
	}
	region := block.Headers[awsRegionHeader]
	if region == "" {
		return "", nil, fmt.Errorf("%w: a certificate has no %s header", ErrMalformed, awsRegionHeader)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", nil, fmt.Errorf("%w: certificate of region %q: %w", ErrMalformed, region, err)
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return "", nil, fmt.Errorf("%w: the certificate of region %q has no RSA key", ErrMalformed, region)
	}
	if bits := key.N.BitLen(); bits < minRSABits {
		return "", nil, fmt.Errorf("%w: the certificate of region %q has a %d-bit key, want at least %d", ErrMalformed, region, bits, minRSABits)
	}
	return region, cert, nil
}
