// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package ssh

import (
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
)

// A TPM key created with a fixed signature scheme cannot sign under another
// hash; the TPM backend reports that as an unsupported operation joined with
// pkgtpm2.ErrSignSchemeMismatch, which is a refusal of the algorithm. A TPM
// signs no SHA-1 digest at all, so ssh-rsa is reported as
// store.ErrInvalidHashFunction, which is a refusal of the algorithm too.
func init() {
	backendAlgorithmRefusals = append(backendAlgorithmRefusals,
		pkgtpm2.ErrSignSchemeMismatch, store.ErrInvalidHashFunction)
}
