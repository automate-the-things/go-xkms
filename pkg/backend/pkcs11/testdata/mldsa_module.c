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
 * mldsa_module is a PKCS#11 test fixture: a module that forwards every call
 * to the module named by XKMS_MLDSA_TARGET (SoftHSM in the tests) and adds
 * post-quantum mechanisms to the answers about a token. The token's label
 * chooses what is added, so one module can hold tokens that differ:
 *
 *   mldsa-MIN-MAX  lists ML-DSA generation, ML-DSA signing and ML-KEM
 *                  generation, and reports MIN and MAX as the key sizes of
 *                  ML-DSA generation
 *   mldsa-nosign   lists ML-DSA generation alone, with room for every set
 *   mldsa-noinfo   lists the same as mldsa-MIN-MAX, C_GetMechanismInfo fails
 *   mldsa-nolist   C_GetMechanismList fails
 *
 * A token under any other label answers as the target does. No key operation is
 * changed: the target refuses to generate a post-quantum key.
 */

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pkcs11.h"

#define ALL_SETS_MIN 1312UL
#define ALL_SETS_MAX 2592UL

static CK_FUNCTION_LIST shim;
static CK_FUNCTION_LIST_PTR target;

struct answer {
	int list_fails;
	int info_fails;
	CK_ULONG added;
	unsigned long min;
	unsigned long max;
};

/* The generation mechanism comes first: mldsa-nosign adds that one alone. */
static const CK_MECHANISM_TYPE mechanisms[] = {
	CKM_ML_DSA_KEY_PAIR_GEN,
	CKM_ML_DSA,
	CKM_ML_KEM_KEY_PAIR_GEN,
};

static struct answer answer_for(CK_SLOT_ID slotID)
{
	struct answer a = { 0, 0, 0, 0, 0 };
	CK_TOKEN_INFO info;
	char label[sizeof(info.label) + 1];

	if (target->C_GetTokenInfo(slotID, &info) != CKR_OK)
		return a;
	memcpy(label, info.label, sizeof(info.label));
	label[sizeof(info.label)] = '\0';

	if (strncmp(label, "mldsa-nolist ", 13) == 0) {
		a.list_fails = 1;
	} else if (strncmp(label, "mldsa-noinfo ", 13) == 0) {
		a.added = 3;
		a.info_fails = 1;
	} else if (strncmp(label, "mldsa-nosign ", 13) == 0) {
		a.added = 1;
		a.min = ALL_SETS_MIN;
		a.max = ALL_SETS_MAX;
	} else if (sscanf(label, "mldsa-%lu-%lu", &a.min, &a.max) == 2) {
		a.added = 3;
	}
	return a;
}

static CK_RV pq_GetMechanismList(CK_SLOT_ID slotID, CK_MECHANISM_TYPE_PTR pMechanismList,
				 CK_ULONG_PTR pulCount)
{
	struct answer a = answer_for(slotID);
	CK_ULONG room;
	CK_RV rv;

	if (a.list_fails)
		return CKR_DEVICE_ERROR;
	if (pulCount == NULL_PTR)
		return CKR_ARGUMENTS_BAD;

	room = *pulCount;
	rv = target->C_GetMechanismList(slotID, pMechanismList, pulCount);
	if (rv != CKR_OK)
		return rv;
	if (pMechanismList != NULL_PTR) {
		if (*pulCount + a.added > room) {
			*pulCount += a.added;
			return CKR_BUFFER_TOO_SMALL;
		}
		memcpy(pMechanismList + *pulCount, mechanisms, a.added * sizeof(mechanisms[0]));
	}
	*pulCount += a.added;
	return CKR_OK;
}

static CK_RV pq_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type,
				 CK_MECHANISM_INFO_PTR pInfo)
{
	struct answer a = answer_for(slotID);

	if (type != CKM_ML_DSA_KEY_PAIR_GEN || a.added == 0)
		return target->C_GetMechanismInfo(slotID, type, pInfo);
	if (a.info_fails)
		return CKR_DEVICE_ERROR;
	if (pInfo == NULL_PTR)
		return CKR_ARGUMENTS_BAD;
	pInfo->ulMinKeySize = a.min;
	pInfo->ulMaxKeySize = a.max;
	pInfo->flags = CKF_GENERATE_KEY_PAIR;
	return CKR_OK;
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
	if (ppFunctionList == NULL_PTR)
		return CKR_ARGUMENTS_BAD;
	if (target == NULL_PTR) {
		const char *path = getenv("XKMS_MLDSA_TARGET");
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
		shim.C_GetMechanismList = pq_GetMechanismList;
		shim.C_GetMechanismInfo = pq_GetMechanismInfo;
	}
	*ppFunctionList = &shim;
	return CKR_OK;
}
