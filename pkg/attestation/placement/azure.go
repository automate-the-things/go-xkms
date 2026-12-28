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
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/cms"
)

const (
	// azureNonceDigits is the length of an Azure document's nonce.
	azureNonceDigits = 10
	// azureTimeLayout is the form of the times an Azure document states.
	azureTimeLayout = "01/02/06 15:04:05 -0700"
	// azureClockSkew is how far the signer's clock may be ahead of this one.
	azureClockSkew = time.Minute
)

// azureDocument is the part of an Azure document's content the verifier reads.
type azureDocument struct {
	Nonce     string `json:"nonce"`
	TimeStamp struct {
		CreatedOn string `json:"createdOn"`
		ExpiresOn string `json:"expiresOn"`
	} `json:"timeStamp"`
}

// verifyAzure checks an Azure identity document: a DER PKCS #7 message that
// carries its content and its signer's certificate. The content is read only
// after the signature and the signer's chain to a held root are verified. The
// document supports one claim, the provider.
func verifyAzure(doc Document, nonce []byte, set keySet, now time.Time) (Claims, error) {
	if len(doc.Signature) != 0 {
		return Claims{}, fmt.Errorf("%w: an Azure document has no detached signature", ErrMalformed)
	}
	content, err := verifyPKCS7(doc.Document, set.roots, now)
	if err != nil {
		return Claims{}, fmt.Errorf("the Azure document: %w", err)
	}
	var document azureDocument
	if err := json.Unmarshal(content, &document); err != nil {
		return Claims{}, fmt.Errorf("%w: Azure document content: %w", ErrMalformed, err)
	}
	if document.Nonce != azureNonce(nonce) {
		return Claims{}, fmt.Errorf("%w: Azure document nonce", ErrNonceMismatch)
	}
	if err := checkAzureValidity(document, now); err != nil {
		return Claims{}, err
	}
	return Claims{InfrastructureProvider: ProviderAzure}, nil
}

// azureNonce returns the nonce an Azure document has to carry for the
// appraisal's nonce: the first ten decimal digits of the nonce's SHA-256
// digest. The digest is read as one unsigned big-endian integer and written in
// decimal without leading zeros; the digits are its ten most significant. An
// integer of fewer than ten digits is padded with zeros on the left.
func azureNonce(nonce []byte) string {
	digest := sha256.Sum256(nonce)
	digits := fmt.Sprintf("%0*d", azureNonceDigits, new(big.Int).SetBytes(digest[:]))
	return digits[:azureNonceDigits]
}

// verifyPKCS7 checks the signature of a DER PKCS #7 message of type id-data
// and that its signer's certificate chains to roots at now, and returns the
// signed content.
func verifyPKCS7(message []byte, roots *x509.CertPool, now time.Time) ([]byte, error) {
	signed, err := cms.Parse(message)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if contentType := signed.EncapContentInfo.EContentType; !contentType.Equal(cms.OIDData) {
		return nil, fmt.Errorf("%w: content type %s", ErrMalformed, contentType)
	}
	signer, certificates, err := signed.Verify(cms.VerifyOptions{RSASignatureAsDigest: true})
	if errors.Is(err, cms.ErrMalformed) {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForged, err)
	}
	if err := checkSignerKey(signer); err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range certificates {
		intermediates.AddCert(certificate)
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("%w: signer certificate: %w", ErrForged, err)
	}
	return signed.EncapContentInfo.EContent, nil
}

// checkSignerKey refuses a signer whose RSA key is under minRSABits, or whose
// certificate states a key usage that does not allow a signature over data.
func checkSignerKey(signer *x509.Certificate) error {
	if key, ok := signer.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() < minRSABits {
		return fmt.Errorf("%w: signer key of %d bits", ErrForged, key.N.BitLen())
	}
	const signs = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	if signer.KeyUsage != 0 && signer.KeyUsage&signs == 0 {
		return fmt.Errorf("%w: the signer certificate's key usage allows no signature over data", ErrForged)
	}
	return nil
}

// checkAzureValidity checks the times the document states against now. It has
// to state when it was created and when it expires.
func checkAzureValidity(document azureDocument, now time.Time) error {
	created, err := time.Parse(azureTimeLayout, document.TimeStamp.CreatedOn)
	if err != nil {
		return fmt.Errorf("%w: Azure document creation time: %w", ErrMalformed, err)
	}
	expires, err := time.Parse(azureTimeLayout, document.TimeStamp.ExpiresOn)
	if err != nil {
		return fmt.Errorf("%w: Azure document expiry: %w", ErrMalformed, err)
	}
	if !now.Before(expires) {
		return fmt.Errorf("%w: Azure document expired at %s", ErrExpired, expires.UTC().Format(time.RFC3339))
	}
	if created.After(now.Add(azureClockSkew)) {
		return fmt.Errorf("%w: Azure document is created at %s", ErrExpired, created.UTC().Format(time.RFC3339))
	}
	return nil
}

// parseRoots reads the PEM certificates a document signer's chain may end in.
// Each one is a trust anchor, an intermediate authority among them too. Input
// that holds anything but certificates of authorities is refused.
func parseRoots(published []byte) (keySet, error) {
	roots := x509.NewCertPool()
	count := 0
	for rest := bytes.TrimSpace(published); len(rest) != 0; count++ {
		// Decode skips what is before a block, so that is checked here.
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return keySet{}, fmt.Errorf("%w: text that is not PEM after %d certificates", ErrMalformed, count)
		}
		block, after := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return keySet{}, fmt.Errorf("%w: PEM block %d is not a certificate", ErrMalformed, count+1)
		}
		root, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return keySet{}, fmt.Errorf("%w: certificate %d: %w", ErrMalformed, count+1, err)
		}
		if err := checkAuthority(root); err != nil {
			return keySet{}, fmt.Errorf("certificate %d: %w", count+1, err)
		}
		roots.AddCert(root)
		rest = bytes.TrimSpace(after)
	}
	if count == 0 {
		return keySet{}, fmt.Errorf("%w: no certificate", ErrMalformed)
	}
	return keySet{roots: roots}, nil
}

// checkAuthority refuses a certificate that may not sign other certificates,
// or whose RSA key is under minRSABits.
func checkAuthority(root *x509.Certificate) error {
	if !root.BasicConstraintsValid || !root.IsCA || (root.KeyUsage != 0 && root.KeyUsage&x509.KeyUsageCertSign == 0) {
		return fmt.Errorf("%w: %q is not a certificate authority", ErrMalformed, root.Subject)
	}
	if key, ok := root.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() < minRSABits {
		return fmt.Errorf("%w: %q has a key of %d bits", ErrMalformed, root.Subject, key.N.BitLen())
	}
	return nil
}
