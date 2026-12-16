// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

//go:build awskms

package ssh

import "github.com/jeremyhahn/go-xkms/pkg/backend/awskms"

func init() {
	backendAlgorithmRefusals = append(backendAlgorithmRefusals, awskms.ErrInvalidAlgorithm)
}
