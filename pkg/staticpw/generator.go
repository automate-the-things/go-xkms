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

package staticpw

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Character class constants used by GeneratePassword.
const (
	// CharsetUpper contains uppercase ASCII letters.
	CharsetUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

	// CharsetLower contains lowercase ASCII letters.
	CharsetLower = "abcdefghijklmnopqrstuvwxyz"

	// CharsetDigits contains ASCII decimal digits.
	CharsetDigits = "0123456789"

	// CharsetSymbols contains safe special characters that are universally
	// accepted by web forms, terminals, and clipboard without breaking
	// quoting, escaping, or copy-paste.
	CharsetSymbols = "!@#$%^&*()-_=+?."

	// CharsetAlphanumeric contains uppercase and lowercase ASCII letters
	// plus digits.
	CharsetAlphanumeric = CharsetLower + CharsetUpper + CharsetDigits

	// CharsetAll extends CharsetAlphanumeric with safe special characters.
	CharsetAll = CharsetAlphanumeric + CharsetSymbols
)

// Password length boundaries.
const (
	// DefaultLength is the password length used when zero is provided.
	DefaultLength = 32

	// MinLength is the minimum allowed password length.
	MinLength = 8

	// MaxLength is the maximum allowed password or PIN length.
	MaxLength = 128
)

// characterClasses defines the four standard character classes used for
// guaranteed minimum representation when generating with CharsetAll.
var characterClasses = []string{
	CharsetUpper,
	CharsetLower,
	CharsetDigits,
	CharsetSymbols,
}

// GeneratePassword produces a cryptographically random password of the
// requested length drawn from the specified charset.
//
// If length is 0, DefaultLength (32) is used. If charset is the empty string
// or "all", CharsetAll is used. The literal value "alphanumeric" selects
// CharsetAlphanumeric.
//
// When the "all" charset is selected, the generator guarantees at least
// length/8 (minimum 1) characters from each class (upper, lower, digits,
// symbols) to ensure visually strong passwords. Remaining slots are filled
// from the full charset. All positions are then shuffled with Fisher-Yates.
//
// The implementation uses crypto/rand.Int for uniform distribution, avoiding
// modulo bias.
func GeneratePassword(length int, charset string) (string, error) {
	if length == 0 {
		length = DefaultLength
	}
	if length < MinLength || length > MaxLength {
		return "", ErrInvalidLength
	}

	resolved := resolveCharset(charset)

	// Use guaranteed-mix generation for the "all" charset.
	if charset == "" || charset == "all" {
		return generateBalanced(length)
	}

	return generateUniform(length, resolved)
}

// generateBalanced produces a password with guaranteed minimum representation
// from each character class (upper, lower, digits, symbols), then fills
// remaining slots from the full charset and shuffles everything.
func generateBalanced(length int) (string, error) {
	// Guarantee at least length/8 chars per class (min 1).
	perClass := length / 8
	if perClass < 1 {
		perClass = 1
	}

	buf := make([]byte, 0, length)

	// Pick guaranteed characters from each class.
	for _, class := range characterClasses {
		chars, err := randChars(class, perClass)
		if err != nil {
			return "", err
		}
		buf = append(buf, chars...)
	}

	// Fill remaining slots from the full charset.
	remaining := length - len(buf)
	if remaining > 0 {
		chars, err := randChars(CharsetAll, remaining)
		if err != nil {
			return "", err
		}
		buf = append(buf, chars...)
	}

	// Fisher-Yates shuffle to randomize positions.
	if err := shuffle(buf); err != nil {
		return "", err
	}

	return string(buf), nil
}

// generateUniform produces a password by uniformly sampling from the charset.
func generateUniform(length int, charset string) (string, error) {
	buf := make([]byte, length)
	charsetLen := big.NewInt(int64(len(charset)))

	for i := range buf {
		idx, err := rand.Int(rand.Reader, charsetLen)
		if err != nil {
			return "", &errs.Detail{Err: ErrGenerateFailed, Detail: fmt.Sprintf("%v", err)}
		}
		buf[i] = charset[idx.Int64()]
	}

	return string(buf), nil
}

// randChars picks n cryptographically random characters from the charset.
func randChars(charset string, n int) ([]byte, error) {
	buf := make([]byte, n)
	charsetLen := big.NewInt(int64(len(charset)))

	for i := range buf {
		idx, err := rand.Int(rand.Reader, charsetLen)
		if err != nil {
			return nil, &errs.Detail{Err: ErrGenerateFailed, Detail: fmt.Sprintf("%v", err)}
		}
		buf[i] = charset[idx.Int64()]
	}

	return buf, nil
}

// shuffle performs an in-place Fisher-Yates shuffle using crypto/rand.
func shuffle(buf []byte) error {
	for i := len(buf) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return &errs.Detail{Err: ErrGenerateFailed, Detail: fmt.Sprintf("%v", err)}
		}
		buf[i], buf[j.Int64()] = buf[j.Int64()], buf[i]
	}
	return nil
}

// resolveCharset maps a charset name to the corresponding character string.
// Any non-empty, unrecognized string is treated as a custom charset.
func resolveCharset(charset string) string {
	switch charset {
	case "", "all":
		return CharsetAll
	case "alphanumeric":
		return CharsetAlphanumeric
	default:
		return charset
	}
}

// PINPolicy is a mask of the character classes allowed and required in a PIN.
// Each selected class must occur at least once.
type PINPolicy uint8

const (
	// PINPolicyUppercase selects ASCII uppercase letters.
	PINPolicyUppercase PINPolicy = 1 << iota
	// PINPolicyLowercase selects ASCII lowercase letters.
	PINPolicyLowercase
	// PINPolicyDigits selects ASCII decimal digits.
	PINPolicyDigits
	// PINPolicySymbols selects the safe special characters in CharsetSymbols.
	PINPolicySymbols
	// PINPolicyAll selects all four classes.
	PINPolicyAll = PINPolicyUppercase | PINPolicyLowercase | PINPolicyDigits | PINPolicySymbols
)

// GeneratePIN returns a cryptographically random PIN of exactly length ASCII
// characters, uniformly distributed over all PINs satisfying policy. A policy
// must select at least one known class, and length must accommodate every
// selected class without exceeding MaxLength.
func GeneratePIN(length int, policy PINPolicy) (string, error) {
	return generatePIN(rand.Reader, length, policy)
}

func generatePIN(reader io.Reader, length int, policy PINPolicy) (string, error) {
	if policy == 0 || policy&^PINPolicyAll != 0 {
		return "", fmt.Errorf("generate PIN: invalid character-class policy %d", policy)
	}

	var alphabet string
	var required []string
	for _, class := range []struct {
		flag  PINPolicy
		chars string
	}{
		{PINPolicyUppercase, CharsetUpper},
		{PINPolicyLowercase, CharsetLower},
		{PINPolicyDigits, CharsetDigits},
		{PINPolicySymbols, CharsetSymbols},
	} {
		if policy&class.flag != 0 {
			alphabet += class.chars
			required = append(required, class.chars)
		}
	}
	if length < len(required) {
		return "", fmt.Errorf("generate PIN: length %d is less than the %d required character classes", length, len(required))
	}

	if length > MaxLength {
		return "", fmt.Errorf("generate PIN: length %d exceeds maximum %d", length, MaxLength)
	}

	// Every candidate has the same probability, since all positions are
	// drawn independently from the same alphabet. Rejecting whole candidates
	// without a limit preserves uniformity over the policy-compliant PINs.
	buf := make([]byte, length)
	alphabetLen := big.NewInt(int64(len(alphabet)))
	for {
		for i := range buf {
			idx, err := rand.Int(reader, alphabetLen)
			if err != nil {
				return "", fmt.Errorf("generate PIN: draw random character: %w", err)
			}
			buf[i] = alphabet[idx.Int64()]
		}

		pin := string(buf)
		matched := 0
		for _, class := range required {
			if strings.ContainsAny(pin, class) {
				matched++
			}
		}
		if matched == len(required) {
			return pin, nil
		}
	}
}
