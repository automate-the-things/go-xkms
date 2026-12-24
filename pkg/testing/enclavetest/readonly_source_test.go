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

package enclavetest

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-enclave"
)

// NewMemory and Allocator.New wipe the source they take over. A frozen enclave's
// view cannot be wiped, so both must refuse it with ErrSourceReadOnly and leave
// the held secret as it was, instead of crashing the process on the wipe.
// Sealing such a view returns ErrSealSourceReadOnly instead, and NewMemoryCopy
// accepts it, because it copies the source and never wipes it.
func TestEnclaveConstructors_RefuseAFrozenSource(t *testing.T) {
	secret := []byte("a secret already held in a frozen enclave")
	alloc, err := enclave.ProcessAllocator()
	if err != nil {
		t.Fatalf("ProcessAllocator: %v", err)
	}
	constructors := map[string]func([]byte) (enclave.ByteAccess, error){
		"NewMemory":     func(b []byte) (enclave.ByteAccess, error) { return enclave.NewMemory(b) },
		"Allocator.New": alloc.New,
	}
	for name, construct := range constructors {
		t.Run(name, func(t *testing.T) {
			held, err := alloc.New(bytes.Clone(secret))
			if err != nil {
				t.Fatalf("hold the secret: %v", err)
			}
			defer held.Destroy()

			var refusal error
			if err := held.WithBytes(func(view []byte) error {
				var moved enclave.ByteAccess
				if moved, refusal = construct(view); refusal == nil {
					moved.Destroy()
				}
				return nil
			}); err != nil {
				t.Fatalf("WithBytes: %v", err)
			}
			if !errors.Is(refusal, enclave.ErrSourceReadOnly) {
				t.Fatalf("err = %v, want ErrSourceReadOnly", refusal)
			}
			if err := held.WithBytes(func(view []byte) error {
				if !bytes.Equal(view, secret) {
					t.Error("the refused source was changed")
				}
				return nil
			}); err != nil {
				t.Fatalf("WithBytes after the refusal: %v", err)
			}
		})
	}
}
