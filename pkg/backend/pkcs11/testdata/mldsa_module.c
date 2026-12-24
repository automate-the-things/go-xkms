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
 * chooses the answer, so one module can hold tokens that differ:
 *
 *   mldsa-MIN-MAX       lists ML-DSA generation, ML-DSA signing and ML-KEM
 *                       generation, and reports MIN and MAX as the key sizes
 *                       of both ML-DSA mechanisms
 *   mldsa-MIN-MAX-SMIN-SMAX
 *                       the same, with SMIN and SMAX as the key sizes of
 *                       ML-DSA signing
 *   mldsa-verifyonly    every set, ML-DSA signing has the verify flag alone
 *   mldsa-nogenerate    every set, ML-DSA generation has no flag
 *   mldsa-nosign        lists ML-DSA generation alone, with room for every set
 *   mldsa-noinfo        every set, C_GetMechanismInfo fails for both
 *   mldsa-nosigninfo    every set, C_GetMechanismInfo fails for signing
 *   mldsa-nolist        C_GetMechanismList fails
 *   noaesmodes          lists what the target lists without AES-CBC,
 *                       AES-CBC-PAD and AES-ECB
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
	int hides_aes_modes;
	CK_ULONG added;
	CK_RV generate_rv;
	CK_RV sign_rv;
	CK_MECHANISM_INFO generate;
	CK_MECHANISM_INFO sign;
};

/* The generation mechanism comes first: mldsa-nosign adds that one alone. */
static const CK_MECHANISM_TYPE mechanisms[] = {
	CKM_ML_DSA_KEY_PAIR_GEN,
	CKM_ML_DSA,
	CKM_ML_KEM_KEY_PAIR_GEN,
};

static int labelled(const char *label, const char *name)
{
	size_t n = strlen(name);

	return strncmp(label, name, n) == 0 && (label[n] == ' ' || label[n] == '\0');
}

static struct answer answer_for(CK_SLOT_ID slotID)
{
	struct answer a = {
		.generate_rv = CKR_OK,
		.sign_rv = CKR_OK,
		.generate = { ALL_SETS_MIN, ALL_SETS_MAX, CKF_GENERATE_KEY_PAIR },
		.sign = { ALL_SETS_MIN, ALL_SETS_MAX, CKF_SIGN | CKF_VERIFY },
	};
	CK_TOKEN_INFO info;
	char label[sizeof(info.label) + 1];
	unsigned long min, max, sign_min, sign_max;
	int numbers;

	if (target->C_GetTokenInfo(slotID, &info) != CKR_OK)
		return a;
	memcpy(label, info.label, sizeof(info.label));
	label[sizeof(info.label)] = '\0';

	if (labelled(label, "noaesmodes")) {
		a.hides_aes_modes = 1;
	} else if (labelled(label, "mldsa-nolist")) {
		a.list_fails = 1;
	} else if (labelled(label, "mldsa-nosign")) {
		a.added = 1;
	} else if (labelled(label, "mldsa-noinfo")) {
		a.added = 3;
		a.generate_rv = CKR_DEVICE_ERROR;
		a.sign_rv = CKR_DEVICE_ERROR;
	} else if (labelled(label, "mldsa-nosigninfo")) {
		a.added = 3;
		a.sign_rv = CKR_DEVICE_ERROR;
	} else if (labelled(label, "mldsa-verifyonly")) {
		a.added = 3;
		a.sign.flags = CKF_VERIFY;
	} else if (labelled(label, "mldsa-nogenerate")) {
		a.added = 3;
		a.generate.flags = 0;
	} else {
		numbers = sscanf(label, "mldsa-%lu-%lu-%lu-%lu", &min, &max, &sign_min, &sign_max);
		if (numbers >= 2) {
			a.added = 3;
			a.generate.ulMinKeySize = min;
			a.generate.ulMaxKeySize = max;
			a.sign.ulMinKeySize = numbers == 4 ? sign_min : min;
			a.sign.ulMaxKeySize = numbers == 4 ? sign_max : max;
		}
	}
	return a;
}

/* Answers C_GetMechanismList with the target's list less the AES modes. */
static CK_RV list_without_aes_modes(CK_SLOT_ID slotID, CK_MECHANISM_TYPE_PTR pMechanismList,
				    CK_ULONG_PTR pulCount)
{
	CK_MECHANISM_TYPE all[512];
	CK_ULONG count = sizeof(all) / sizeof(all[0]);
	CK_ULONG room = *pulCount;
	CK_ULONG kept = 0;
	CK_ULONG i;
	CK_RV rv = target->C_GetMechanismList(slotID, all, &count);

	if (rv != CKR_OK)
		return rv;
	for (i = 0; i < count; i++) {
		if (all[i] != CKM_AES_CBC && all[i] != CKM_AES_CBC_PAD && all[i] != CKM_AES_ECB)
			all[kept++] = all[i];
	}
	*pulCount = kept;
	if (pMechanismList == NULL_PTR)
		return CKR_OK;
	if (kept > room)
		return CKR_BUFFER_TOO_SMALL;
	memcpy(pMechanismList, all, kept * sizeof(all[0]));
	return CKR_OK;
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
	if (a.hides_aes_modes)
		return list_without_aes_modes(slotID, pMechanismList, pulCount);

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
	int generate = type == CKM_ML_DSA_KEY_PAIR_GEN && a.added >= 1;
	int sign = type == CKM_ML_DSA && a.added >= 2;
	CK_RV rv = generate ? a.generate_rv : a.sign_rv;

	if (!generate && !sign)
		return target->C_GetMechanismInfo(slotID, type, pInfo);
	if (rv != CKR_OK)
		return rv;
	if (pInfo == NULL_PTR)
		return CKR_ARGUMENTS_BAD;
	*pInfo = generate ? a.generate : a.sign;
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
