// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

//go:build awskms

package ssh_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
)

func TestSignWithAlgorithm_AWSKMSAlgorithmRefusalIsTyped(t *testing.T) {
	assertTypedRefusal(t, awskms.ErrInvalidAlgorithm)
}
