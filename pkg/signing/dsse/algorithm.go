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

package dsse

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	_ "crypto/sha256" // registers SHA-256
	_ "crypto/sha512" // registers SHA-384 and SHA-512
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// algorithmMember is the top-level member of a signed payload that names
// its signature algorithm.
const algorithmMember = "signatureAlgorithm"

// ML-DSA-65 (FIPS 204) signs the message itself with an empty context. Its
// name is its key algorithm too: a key has one parameter set.
const (
	nameMLDSA65 = cryptoagility.Name(types.QuantumAlgorithmMLDSA65)
	keyMLDSA65  = types.KeyAlgorithmString(types.QuantumAlgorithmMLDSA65)
)

// algorithm is how one signature algorithm name signs.
type algorithm struct {
	key  types.KeyAlgorithmString
	hash crypto.Hash // zero when the key signs the message itself
	pss  bool
}

// algorithms are the names this package signs and verifies with. A name it
// does not hold is refused: a hybrid pair is never read as one of its parts.
var algorithms = map[cryptoagility.Name]algorithm{
	cryptoagility.Name(types.SigECDSAWithSHA256): {key: types.AlgorithmECDSA, hash: crypto.SHA256},
	cryptoagility.Name(types.SigECDSAWithSHA384): {key: types.AlgorithmECDSA, hash: crypto.SHA384},
	cryptoagility.Name(types.SigECDSAWithSHA512): {key: types.AlgorithmECDSA, hash: crypto.SHA512},
	cryptoagility.Name(types.SigEd25519):         {key: types.AlgorithmEd25519},

	nameMLDSA65: {key: keyMLDSA65},
	cryptoagility.Name(types.SigSHA256WithRSA):    {key: types.AlgorithmRSA, hash: crypto.SHA256},
	cryptoagility.Name(types.SigSHA384WithRSA):    {key: types.AlgorithmRSA, hash: crypto.SHA384},
	cryptoagility.Name(types.SigSHA512WithRSA):    {key: types.AlgorithmRSA, hash: crypto.SHA512},
	cryptoagility.Name(types.SigSHA256WithRSAPSS): {key: types.AlgorithmRSA, hash: crypto.SHA256, pss: true},
	cryptoagility.Name(types.SigSHA384WithRSAPSS): {key: types.AlgorithmRSA, hash: crypto.SHA384, pss: true},
	cryptoagility.Name(types.SigSHA512WithRSAPSS): {key: types.AlgorithmRSA, hash: crypto.SHA512, pss: true},
}

// standardKey returns publicKey as the standard library's type. Only an
// ML-DSA key has another form, that of the backend that holds it, which the
// policies do not read. Any other key is returned as it is.
func standardKey(publicKey crypto.PublicKey) (crypto.PublicKey, error) {
	backendKey, ok := publicKey.(interface {
		MLDSA() (*mldsa.PublicKey, error)
	})
	if !ok {
		return publicKey, nil
	}
	key, err := backendKey.MLDSA()
	if err != nil {
		return nil, &errs.Joined{Lead: ErrUnsupportedKey, Detail: "ml-dsa: malformed public key", Cause: err}
	}
	return key, nil
}

// ecdsaPoint is an ecdsa.PublicKey whose coordinates can be tested for nil:
// the standard library deprecates reading them, and none of its methods
// returns an error for a missing one.
type ecdsaPoint struct {
	elliptic.Curve
	X, Y *big.Int
}

// keyAlgorithm returns the key algorithm of publicKey, a standardKey. A key
// that is nil, or that no signature can verify under, is ErrUnsupportedKey,
// so nothing after this check meets one.
func keyAlgorithm(publicKey crypto.PublicKey) (types.KeyAlgorithmString, error) {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		// The modulus is a product of odd primes, and the exponent has no
		// factor in common with the even order of its group.
		if key == nil || key.N == nil || key.N.Sign() <= 0 || key.N.Bit(0) == 0 || key.E < 2 || key.E%2 == 0 {
			return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: "rsa: malformed public key"}
		}
		return types.AlgorithmRSA, nil
	case *ecdsa.PublicKey:
		if key == nil {
			return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: "ecdsa: malformed public key"}
		}
		switch key.Curve {
		case elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: "ecdsa: unknown curve"}
		}
		// Bytes panics on a missing coordinate.
		if point := ecdsaPoint(*key); point.X == nil || point.Y == nil {
			return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: "ecdsa: malformed public key"}
		}
		if _, err := key.Bytes(); err != nil {
			return "", &errs.Joined{Lead: ErrUnsupportedKey, Detail: "ecdsa: malformed public key", Cause: err}
		}
		return types.AlgorithmECDSA, nil
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: "ed25519: public key of " + strconv.Itoa(len(key)) + " bytes"}
		}
		return types.AlgorithmEd25519, nil
	case *mldsa.PublicKey:
		if key == nil || *key == (mldsa.PublicKey{}) {
			return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: "ml-dsa: malformed public key"}
		}
		return types.KeyAlgorithmString(key.Parameters().String()), nil
	}
	return "", &errs.Detail{Err: ErrUnsupportedKey, Detail: fmt.Sprintf("%T", publicKey)}
}

// algorithmFor returns the algorithm name names, for publicKey. A name it
// does not know, or of another key algorithm than publicKey's, is
// ErrAlgorithm.
func algorithmFor(name cryptoagility.Name, publicKey crypto.PublicKey) (algorithm, error) {
	key, err := keyAlgorithm(publicKey)
	if err != nil {
		return algorithm{}, err
	}
	alg, ok := algorithms[name]
	if !ok {
		return algorithm{}, &errs.Detail{Err: ErrAlgorithm, Detail: "unknown name " + strconv.Quote(string(name))}
	}
	if alg.key != key {
		return algorithm{}, &errs.Detail{Err: ErrAlgorithm, Detail: string(name) + " does not fit a key of type " + string(key)}
	}
	return alg, nil
}

// digest returns what the algorithm signs for message: its digest, or
// message itself when the key hashes internally.
func (a algorithm) digest(message []byte) []byte {
	if a.hash == 0 {
		return message
	}
	h := a.hash.New()
	h.Write(message)
	return h.Sum(nil)
}

// pssOptions returns the RSA-PSS options, nil for any other algorithm.
func (a algorithm) pssOptions() *rsa.PSSOptions {
	if !a.pss {
		return nil
	}
	return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: a.hash}
}

// signerOpts returns the options a handle signs the digest with.
func (a algorithm) signerOpts() crypto.SignerOpts {
	if pss := a.pssOptions(); pss != nil {
		return pss
	}
	return a.hash
}

// verify checks one signature over digest, what a.digest returned.
func (a algorithm) verify(publicKey crypto.PublicKey, digest, signature []byte) error {
	return types.NewVerifier(&types.VerifyOpts{Hash: a.hash, PSSOptions: a.pssOptions()}).
		Verify(publicKey, digest, signature)
}

// namedAlgorithm reads the algorithm name of a payload that is not verified
// yet, and nothing else of it. named is false for a payload without the
// member, which one that is no JSON object is too. A member that is
// repeated, spelled in another case (encoding/json would read it as the same
// one), or not a name is ErrAlgorithm.
func namedAlgorithm(payload []byte) (name cryptoagility.Name, named bool, err error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", false, nil
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		member, ok := token.(string)
		if !ok {
			break
		}
		var value json.RawMessage
		valueErr := decoder.Decode(&value)
		if strings.EqualFold(member, algorithmMember) {
			if named || member != algorithmMember {
				return "", true, &errs.Detail{Err: ErrAlgorithm, Detail: "ambiguous payload member " + strconv.Quote(member)}
			}
			named = true
			if valueErr != nil || json.Unmarshal(value, &name) != nil || name == "" {
				return "", true, &errs.Detail{Err: ErrAlgorithm, Detail: "payload member " + algorithmMember + " is not a name"}
			}
		}
		if valueErr != nil {
			break
		}
	}
	if named && !json.Valid(payload) {
		return "", true, &errs.Detail{Err: ErrAlgorithm, Detail: "payload is not valid JSON"}
	}
	return name, named, nil
}

// permit checks a signature name by publicKey for use against each policy
// (docs/crypto-agility/engineering.md sections 4 to 6). A zero verifyAt is a
// new signature, which every policy must allow; any other is the time an
// existing signature is verified at, when a name a policy retired still
// passes until its VerifyUntil. A nil policy, and one that does not list
// use, limits nothing; an invalid policy and an unknown use are errors.
func permit(use cryptoagility.Use, name cryptoagility.Name, publicKey crypto.PublicKey, verifyAt time.Time, policies ...*cryptoagility.Policy) error {
	if _, err := use.KindOf(name); err != nil {
		return &errs.Joined{Lead: cryptoagility.ErrNoAllowedAlgorithm, Cause: err}
	}
	for _, p := range policies {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	for _, p := range policies {
		if !cryptoagility.ListsUse(use, p, nil) {
			continue
		}
		if !verifyAt.IsZero() {
			if err := cryptoagility.PermitVerify(use, name, p, nil, verifyAt); err != nil {
				return err
			}
			if cryptoagility.Permit(use, name, p, nil) != nil {
				// Verifiable but not for new use: retired, inside its
				// grace period, which no other limit of p shortens.
				continue
			}
		}
		// The minimums judge the key itself, not only the name.
		key, err := cryptoagility.KeyFromPublic(publicKey)
		if err != nil {
			return &errs.Joined{Lead: cryptoagility.ErrNoAllowedAlgorithm, Cause: err}
		}
		allowed, err := cryptoagility.Allowed(use, cryptoagility.NewSet(name), p, nil, key)
		if err != nil {
			return &errs.Joined{Lead: cryptoagility.ErrNoAllowedAlgorithm, Cause: err}
		}
		if !allowed.Contains(name) {
			return &errs.Detail{Err: cryptoagility.ErrNoAllowedAlgorithm, Detail: string(use) + " " + string(name) + " with the signer's key"}
		}
	}
	return nil
}
