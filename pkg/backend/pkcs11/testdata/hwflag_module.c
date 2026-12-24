/*
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of go-xkms.
 *
 * go-xkms is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 *
 * hwflag_module is a PKCS#11 test fixture: a module that forwards every call
 * to the module named by XKMS_HWFLAG_TARGET (SoftHSM in the tests) and
 * advertises hardware it does not have -- CKF_HW on every mechanism and
 * CKF_HW_SLOT on every slot -- while every key stays in the software token.
 * custody_test.go builds it to prove those flags are not taken as evidence
 * of a key's hardware residency.
 */

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#include "pkcs11.h"

#ifndef CKF_HW
#define CKF_HW 0x00000001UL
#endif
#ifndef CKF_HW_SLOT
#define CKF_HW_SLOT 0x00000004UL
#endif

static CK_FUNCTION_LIST shim;
static CK_FUNCTION_LIST_PTR target;

static CK_RV hw_GetSlotInfo(CK_SLOT_ID slotID, CK_SLOT_INFO_PTR pInfo)
{
	CK_RV rv = target->C_GetSlotInfo(slotID, pInfo);
	if (rv == CKR_OK && pInfo != NULL_PTR)
		pInfo->flags |= CKF_HW_SLOT;
	return rv;
}

static CK_RV hw_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type,
				 CK_MECHANISM_INFO_PTR pInfo)
{
	CK_RV rv = target->C_GetMechanismInfo(slotID, type, pInfo);
	if (rv == CKR_OK && pInfo != NULL_PTR)
		pInfo->flags |= CKF_HW;
	return rv;
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
	if (ppFunctionList == NULL_PTR)
		return CKR_ARGUMENTS_BAD;
	if (target == NULL_PTR) {
		const char *path = getenv("XKMS_HWFLAG_TARGET");
		void *lib;
		CK_RV (*get)(CK_FUNCTION_LIST_PTR_PTR);
		CK_RV rv;

		if (path == NULL)
			return CKR_GENERAL_ERROR;
		lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
		if (lib == NULL)
			return CKR_GENERAL_ERROR;
		get = (CK_RV (*)(CK_FUNCTION_LIST_PTR_PTR))dlsym(lib, "C_GetFunctionList");
		if (get == NULL)
			return CKR_GENERAL_ERROR;
		rv = get(&target);
		if (rv != CKR_OK)
			return rv;
		memcpy(&shim, target, sizeof(shim));
		shim.C_GetFunctionList = C_GetFunctionList;
		shim.C_GetSlotInfo = hw_GetSlotInfo;
		shim.C_GetMechanismInfo = hw_GetMechanismInfo;
	}
	*ppFunctionList = &shim;
	return CKR_OK;
}
