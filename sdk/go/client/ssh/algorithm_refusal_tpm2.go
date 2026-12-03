// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package ssh

import pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"

// A TPM key created with a fixed signature scheme cannot sign under another
// hash; the TPM backend reports that as an unsupported operation joined with
// pkgtpm2.ErrSignSchemeMismatch, which is a refusal of the algorithm.
func init() {
	backendAlgorithmRefusals = append(backendAlgorithmRefusals, pkgtpm2.ErrSignSchemeMismatch)
}
