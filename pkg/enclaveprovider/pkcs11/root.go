package pkcs11

import (
	"bytes"
	"context"
	"crypto/rand"

	enclave "github.com/jeremyhahn/go-enclave"
)

var _ enclave.RootUnsealer = (*RootUnsealer)(nil)

// RootUnsealer opens a root key that [Token.ProvisionRoot] sealed. It serves
// [enclave.ModeRootKey]: hand it to [enclave.WithRootUnsealer]. Its method is
// safe for concurrent use.
type RootUnsealer struct {
	token *Token
	blob  []byte
}

// ProvisionRoot makes a random root key of [enclave.RootKeyBytes] bytes and
// answers it sealed under the key [Open] was given. The root is only ever in
// locked memory and in the token. The caller stores the blob, and hands it to
// [Token.RootUnsealer] at each start.
func (t *Token) ProvisionRoot(ctx context.Context) (sealedRoot []byte, err error) {
	err = withLocked(func(root *[enclave.RootKeyBytes]byte) error {
		if _, err := rand.Read(root[:]); err != nil {
			return err
		}
		sealedRoot, err = t.seal(ctx, purposeRoot, root[:])
		return err
	})
	if err != nil {
		return nil, err
	}
	return sealedRoot, nil
}

// RootUnsealer is an [enclave.RootUnsealer] for a blob of
// [Token.ProvisionRoot], which it copies. It works until the Token is closed.
//
// A blob that is malformed is refused here with an error that matches
// [enclave.ErrSealedAuthentication]; whether the token opens it shows at
// [RootUnsealer.UnsealRoot].
func (t *Token) RootUnsealer(sealedRoot []byte) (*RootUnsealer, error) {
	if _, err := parseBlob(sealedRoot); err != nil {
		return nil, err
	}
	return &RootUnsealer{token: t, blob: bytes.Clone(sealedRoot)}, nil
}

// UnsealRoot opens the root key into dst. Its errors are those of
// [KeyProtector.Unprotect]. It can be called again, after a refusal too.
func (u *RootUnsealer) UnsealRoot(ctx context.Context, dst []byte) error {
	return u.token.unseal(ctx, purposeRoot, u.blob, dst)
}
