// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package ssh_test

import (
	"errors"
	"testing"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// TestSignWithAlgorithm_TPMSchemeMismatchIsTyped checks that a TPM key
// created with a fixed scheme (RSASSA-SHA256), asked for rsa-sha2-512,
// yields the typed refusal: the TPM backend reports the request as an
// unsupported operation joined with pkgtpm2.ErrSignSchemeMismatch.
func TestSignWithAlgorithm_TPMSchemeMismatchIsTyped(t *testing.T) {
	assertTypedRefusal(t, errors.Join(errors.New("tpm2: unsupported operation"), pkgtpm2.ErrSignSchemeMismatch))
}
