// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

//go:build vault

package ssh

import "github.com/jeremyhahn/go-xkms/pkg/backend/vault"

func init() {
	backendAlgorithmRefusals = append(backendAlgorithmRefusals, vault.ErrInvalidAlgorithm)
}
