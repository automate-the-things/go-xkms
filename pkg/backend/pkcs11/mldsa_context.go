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

//go:build pkcs11

package pkcs11

/*
#include <stddef.h>
#include <stdlib.h>

// xkms_sign_additional_context is CK_SIGN_ADDITIONAL_CONTEXT of PKCS#11 v3.2
// (section 6.67.5), which github.com/miekg/pkcs11 does not declare. Cryptoki
// structures are packed to one byte on Windows and nowhere else.
#ifdef _WIN32
#pragma pack(push, 1)
#endif
typedef struct {
	unsigned long  hedgeVariant;
	unsigned char *pContext;
	unsigned long  ulContextLen;
} xkms_sign_additional_context;
#ifdef _WIN32
#pragma pack(pop)
#endif

// No platform pads the structure: on Windows it is packed, elsewhere unsigned
// long is as wide as a pointer.
_Static_assert(offsetof(xkms_sign_additional_context, pContext) == sizeof(unsigned long),
	"pContext does not follow hedgeVariant");
_Static_assert(offsetof(xkms_sign_additional_context, ulContextLen) == sizeof(unsigned long) + sizeof(void *),
	"ulContextLen does not follow pContext");
_Static_assert(sizeof(xkms_sign_additional_context) == 2 * sizeof(unsigned long) + sizeof(void *),
	"xkms_sign_additional_context has padding");

// The fields are set here because cgo cannot name a misaligned field.
static void xkms_set_sign_context(xkms_sign_additional_context *params,
	unsigned long hedgeVariant, void *context, unsigned long contextLen) {
	params->hedgeVariant = hedgeVariant;
	params->pContext = context;
	params->ulContextLen = contextLen;
}
*/
import "C"

import (
	"fmt"
	"unsafe"

	"github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
)

const (
	// maxMLDSAContextLen is the longest context string FIPS 204 allows.
	maxMLDSAContextLen = 255

	// ckhHedgePreferred (CKH_HEDGE_PREFERRED) asks for the hedged signature the
	// token makes when the mechanism has no parameter.
	ckhHedgePreferred = 0
)

// checkMLDSAContext refuses a context string longer than FIPS 204 allows.
func checkMLDSAContext(context string) error {
	if len(context) > maxMLDSAContextLen {
		return &errs.Detail{
			Err:    quantum.ErrSigningFailed,
			Detail: fmt.Sprintf("ML-DSA context is %d bytes, the maximum is %d", len(context), maxMLDSAContextLen),
		}
	}
	return nil
}

// withMLDSAMechanism calls use with the mechanism operation that signs under
// context. An empty context gives a mechanism without a parameter.
//
// The mechanism is valid only until use returns: its parameter points to a copy
// of the context in C memory, which is freed then. use must therefore finish
// C_SignInit, after which the token no longer reads the parameter.
func withMLDSAMechanism(operation uint, context string, use func(*pkcs11.Mechanism) error) error {
	err := checkMLDSAContext(context)
	if err != nil {
		return err
	}
	if context == "" {
		return use(pkcs11.NewMechanism(operation, nil))
	}

	// The binding copies the parameter's bytes and does not follow pointers in
	// them, so the context has to be outside the Go heap.
	contextPtr := C.CBytes([]byte(context))
	defer C.free(contextPtr)

	params := new(C.xkms_sign_additional_context)
	C.xkms_set_sign_context(params, ckhHedgePreferred, contextPtr, C.ulong(len(context)))
	parameter := C.GoBytes(unsafe.Pointer(params), C.int(unsafe.Sizeof(*params)))
	return use(pkcs11.NewMechanism(operation, parameter))
}
