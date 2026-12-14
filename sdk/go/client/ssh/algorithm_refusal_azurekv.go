// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

//go:build azurekv

package ssh

import "github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"

func init() {
	backendAlgorithmRefusals = append(backendAlgorithmRefusals, azurekv.ErrInvalidAlgorithm)
}
