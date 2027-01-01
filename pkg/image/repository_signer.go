package image

import (
	"context"
	"crypto"
	"crypto/rsa"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
)

// RepositorySigners returns the signer of a repository's images: a tenant's
// signing-key service, which signs with the tenant's release key unless the
// tenant named another key for the repository. go-xkms's XKMSService
// implements it (RepositorySigner); its signers sign in the backend.
type RepositorySigners interface {
	RepositorySigner(ctx context.Context, repository string) (crypto.Signer, error)
}

// NewRepositorySigner returns a Signer of the repository's images. When cfg
// sets no Signer, the repository's key from signers signs (the release key
// by default); a Signer cfg sets is kept. cfg is not modified, its
// Certificate must certify the key that signs and its Log must be set (see
// NewSigner).
func NewRepositorySigner(ctx context.Context, signers RepositorySigners, repository string, cfg *SignerConfig) (*Signer, error) {
	if cfg == nil {
		return nil, ErrSignerRequired
	}
	if cfg.Signer != nil {
		return NewSigner(cfg)
	}
	if signers == nil {
		return nil, ErrSignerRequired
	}
	if repository == "" {
		return nil, ErrRepositoryRequired
	}
	// A signer without a log is refused before the repository's key is
	// asked for.
	if cfg.Log == nil {
		return nil, ErrLogRequired
	}
	signer, err := signers.RepositorySigner(ctx, repository)
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, ErrSignerRequired
	}
	// An RSA envelope is signed as PKCS#1 v1.5 over SHA-256
	// (envelopeAlgorithm), so a key whose backend fixes another padding or
	// another hash is refused before it signs.
	if _, isRSA := signer.Public().(*rsa.PublicKey); isRSA {
		algorithm, err := envelopeAlgorithm(signer.Public())
		if err != nil {
			return nil, err
		}
		_, err = dsse.NewSigner(signer, dsse.SignOptions{Algorithm: algorithm, Use: cryptoagility.UseSignedDocument})
		if errors.Is(err, dsse.ErrAlgorithm) {
			return nil, &UnsupportedRSAKeyError{Hash: crypto.SHA256}
		}
		if err != nil {
			return nil, err
		}
	}
	resolved := *cfg
	resolved.Signer = signer
	s, err := NewSigner(&resolved)
	if err != nil {
		return nil, err
	}
	// The repository's key signs only that repository's images.
	s.repository = repository
	return s, nil
}
