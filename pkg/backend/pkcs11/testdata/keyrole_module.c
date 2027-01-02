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
 * keyrole_module is a PKCS#11 test fixture: a module that forwards every call
 * to the module named by XKMS_KEYROLE_TARGET (SoftHSM in the tests) and
 * changes how a token takes a wrapped key. The token's label chooses the
 * change, so one module can hold tokens that differ:
 *
 *   keyrole-onestep   unwraps with CKM_RSA_AES_KEY_WRAP, has no
 *                     CKM_AES_KEY_WRAP_PAD, neither wraps nor unwraps with
 *                     CKM_RSA_PKCS_OAEP, and refuses a key pair made both for
 *                     data and for keys
 *   keyrole-twosteps  lists CKM_RSA_AES_KEY_WRAP for wrapping alone
 *   keyrole-bothways  unwraps with CKM_RSA_AES_KEY_WRAP and has everything the
 *                     target has
 *   keyrole-noway     lists neither CKM_RSA_AES_KEY_WRAP nor
 *                     CKM_AES_KEY_WRAP_PAD, and neither wraps nor unwraps with
 *                     CKM_RSA_PKCS_OAEP
 *   keyrole-optee     as keyrole-onestep, and C_GetTokenInfo gives the
 *                     manufacturer and the model of OP-TEE's token
 *   keyrole-linaro    as keyrole-onestep, and C_GetTokenInfo gives the
 *                     manufacturer of OP-TEE's token but not its model
 *
 * A token under any other label answers as the target does.
 *
 * When XKMS_KEYROLE_RECORD names a file, the one step adds a line to it with
 * the parameters it read: the AES key's bits, the hash, the mask function, the
 * source and the length of the source data. A token labelled keyrole-bothways
 * adds the line "decrypt" when C_DecryptInit is called with CKM_RSA_PKCS_OAEP.
 *
 * When XKMS_KEYROLE_FAIL is "list", "info" or "token", C_GetMechanismList,
 * C_GetMechanismInfo for CKM_RSA_AES_KEY_WRAP or C_GetTokenInfo fails.
 */

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pkcs11.h"

#define KEY_USE_FLAGS (CKF_WRAP | CKF_UNWRAP)
#define MAX_MODULUS 1024

/* PKCS#11 3.2 section 6.1.23, which the project's header leaves out. */
typedef struct {
	CK_ULONG ulAESKeyBits;
	CK_RSA_PKCS_OAEP_PARAMS_PTR pOAEPParams;
} RSA_AES_KEY_WRAP_PARAMS;

enum way { AS_TARGET, ONE_STEP, TWO_STEPS, BOTH_WAYS, NO_WAY };

static CK_FUNCTION_LIST shim;
static CK_FUNCTION_LIST_PTR target;

/* Reports whether the test asks the named query to fail. */
static int fails(const char *query)
{
	const char *failing = getenv("XKMS_KEYROLE_FAIL");

	return failing != NULL && strcmp(failing, query) == 0;
}

static int labelled(const CK_TOKEN_INFO *info, const char *name)
{
	size_t n = strlen(name);

	return memcmp(info->label, name, n) == 0 && info->label[n] == ' ';
}

static enum way way_of_slot(CK_SLOT_ID slotID)
{
	CK_TOKEN_INFO info;

	if (target->C_GetTokenInfo(slotID, &info) != CKR_OK)
		return AS_TARGET;
	if (labelled(&info, "keyrole-onestep") || labelled(&info, "keyrole-optee") ||
	    labelled(&info, "keyrole-linaro"))
		return ONE_STEP;
	if (labelled(&info, "keyrole-twosteps"))
		return TWO_STEPS;
	if (labelled(&info, "keyrole-bothways"))
		return BOTH_WAYS;
	if (labelled(&info, "keyrole-noway"))
		return NO_WAY;
	return AS_TARGET;
}

static enum way way_of_session(CK_SESSION_HANDLE hSession)
{
	CK_SESSION_INFO info;

	if (target->C_GetSessionInfo(hSession, &info) != CKR_OK)
		return AS_TARGET;
	return way_of_slot(info.slotID);
}

/* Fills a blank-padded field of CK_TOKEN_INFO. */
static void pad(CK_UTF8CHAR *field, size_t size, const char *value)
{
	memset(field, ' ', size);
	memcpy(field, value, strlen(value));
}

static CK_RV role_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo)
{
	CK_RV rv = fails("token") ? CKR_DEVICE_ERROR : target->C_GetTokenInfo(slotID, pInfo);
	int optee;

	if (rv != CKR_OK)
		return rv;
	optee = labelled(pInfo, "keyrole-optee");
	if (optee || labelled(pInfo, "keyrole-linaro"))
		pad(pInfo->manufacturerID, sizeof(pInfo->manufacturerID), "Linaro");
	if (optee)
		pad(pInfo->model, sizeof(pInfo->model), "OP-TEE TA");
	return CKR_OK;
}

static int hidden(enum way way, CK_MECHANISM_TYPE type)
{
	if (type == CKM_RSA_AES_KEY_WRAP)
		return way == NO_WAY;
	return type == CKM_AES_KEY_WRAP_PAD && (way == ONE_STEP || way == NO_WAY);
}

static CK_RV role_GetMechanismList(CK_SLOT_ID slotID, CK_MECHANISM_TYPE_PTR pMechanismList,
				   CK_ULONG_PTR pulCount)
{
	enum way way = way_of_slot(slotID);
	CK_MECHANISM_TYPE all[512];
	CK_ULONG count = sizeof(all) / sizeof(all[0]) - 1;
	CK_ULONG kept = 0;
	CK_ULONG room, i;
	CK_RV rv;

	if (fails("list"))
		return CKR_DEVICE_ERROR;
	if (way == AS_TARGET)
		return target->C_GetMechanismList(slotID, pMechanismList, pulCount);
	if (pulCount == NULL_PTR)
		return CKR_ARGUMENTS_BAD;
	rv = target->C_GetMechanismList(slotID, all, &count);
	if (rv != CKR_OK)
		return rv;
	for (i = 0; i < count; i++) {
		if (all[i] != CKM_RSA_AES_KEY_WRAP && !hidden(way, all[i]))
			all[kept++] = all[i];
	}
	if (!hidden(way, CKM_RSA_AES_KEY_WRAP))
		all[kept++] = CKM_RSA_AES_KEY_WRAP;

	room = *pulCount;
	*pulCount = kept;
	if (pMechanismList == NULL_PTR)
		return CKR_OK;
	if (kept > room)
		return CKR_BUFFER_TOO_SMALL;
	memcpy(pMechanismList, all, kept * sizeof(all[0]));
	return CKR_OK;
}

static CK_RV role_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type,
				   CK_MECHANISM_INFO_PTR pInfo)
{
	enum way way = way_of_slot(slotID);
	CK_RV rv;

	if (type == CKM_RSA_AES_KEY_WRAP && fails("info"))
		return CKR_DEVICE_ERROR;
	if (hidden(way, type))
		return CKR_MECHANISM_INVALID;
	if (way != AS_TARGET && type == CKM_RSA_AES_KEY_WRAP) {
		if (pInfo == NULL_PTR)
			return CKR_ARGUMENTS_BAD;
		pInfo->ulMinKeySize = 2048;
		pInfo->ulMaxKeySize = 4096;
		pInfo->flags = way == TWO_STEPS ? CKF_WRAP : KEY_USE_FLAGS;
		return CKR_OK;
	}
	rv = target->C_GetMechanismInfo(slotID, type, pInfo);
	if (rv == CKR_OK && type == CKM_RSA_PKCS_OAEP && (way == ONE_STEP || way == NO_WAY))
		pInfo->flags &= ~(CK_FLAGS)KEY_USE_FLAGS;
	return rv;
}

/* Reports whether the template asks for a use of keys and a use of data. */
static int mixes_roles(const CK_ATTRIBUTE *attrs, CK_ULONG count)
{
	int keys = 0, data = 0;
	CK_ULONG i;

	for (i = 0; i < count; i++) {
		if (attrs[i].ulValueLen != sizeof(CK_BBOOL) || attrs[i].pValue == NULL_PTR ||
		    *(CK_BBOOL *)attrs[i].pValue == CK_FALSE)
			continue;
		switch (attrs[i].type) {
		case CKA_WRAP:
		case CKA_UNWRAP:
			keys = 1;
			break;
		case CKA_ENCRYPT:
		case CKA_DECRYPT:
		case CKA_SIGN:
		case CKA_VERIFY:
			data = 1;
			break;
		default:
			break;
		}
	}
	return keys && data;
}

static CK_RV role_GenerateKeyPair(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
				  CK_ATTRIBUTE_PTR pPublic, CK_ULONG ulPublic,
				  CK_ATTRIBUTE_PTR pPrivate, CK_ULONG ulPrivate,
				  CK_OBJECT_HANDLE_PTR phPublic, CK_OBJECT_HANDLE_PTR phPrivate)
{
	if (way_of_session(hSession) == ONE_STEP &&
	    (mixes_roles(pPublic, ulPublic) || mixes_roles(pPrivate, ulPrivate)))
		return CKR_TEMPLATE_INCONSISTENT;
	return target->C_GenerateKeyPair(hSession, pMechanism, pPublic, ulPublic, pPrivate,
					 ulPrivate, phPublic, phPrivate);
}

/* Adds a line to the record: the parameters p, or "decrypt" without any. */
static CK_RV record(const RSA_AES_KEY_WRAP_PARAMS *p)
{
	const char *path = getenv("XKMS_KEYROLE_RECORD");
	FILE *f;

	if (path == NULL)
		return CKR_OK;
	f = fopen(path, "a");
	if (f == NULL)
		return CKR_DEVICE_ERROR;
	if (p == NULL)
		fputs("decrypt\n", f);
	else
		fprintf(f, "bits=%lu hash=%#lx mgf=%lu source=%lu data=%lu\n", p->ulAESKeyBits,
			p->pOAEPParams->hashAlg, p->pOAEPParams->mgf, p->pOAEPParams->source,
			p->pOAEPParams->ulSourceDataLen);
	return fclose(f) == 0 ? CKR_OK : CKR_DEVICE_ERROR;
}

/* Recovers the AES key with a copy of the wrapping key that may decrypt. */
static CK_RV open_aes_key(CK_SESSION_HANDLE hSession, const RSA_AES_KEY_WRAP_PARAMS *p,
			  CK_OBJECT_HANDLE hWrapping, CK_BYTE_PTR pBlob, CK_ULONG ulModulus,
			  CK_BYTE_PTR pKey, CK_ULONG_PTR pulKey)
{
	CK_BBOOL yes = CK_TRUE, no = CK_FALSE;
	CK_ATTRIBUTE copy[] = {
		{ CKA_TOKEN, &no, sizeof(no) },
		{ CKA_DECRYPT, &yes, sizeof(yes) },
	};
	CK_MECHANISM oaep = { CKM_RSA_PKCS_OAEP, p->pOAEPParams, sizeof(*p->pOAEPParams) };
	CK_OBJECT_HANDLE hCopy;
	CK_RV rv, destroyed;

	rv = target->C_CopyObject(hSession, hWrapping, copy, 2, &hCopy);
	if (rv != CKR_OK)
		return rv;
	rv = target->C_DecryptInit(hSession, &oaep, hCopy);
	if (rv == CKR_OK)
		rv = target->C_Decrypt(hSession, pBlob, ulModulus, pKey, pulKey);
	destroyed = target->C_DestroyObject(hSession, hCopy);
	return rv != CKR_OK ? rv : destroyed;
}

static CK_RV one_step(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
		      CK_OBJECT_HANDLE hWrapping, CK_BYTE_PTR pBlob, CK_ULONG ulBlob,
		      CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount, CK_OBJECT_HANDLE_PTR phKey)
{
	const RSA_AES_KEY_WRAP_PARAMS *p = pMechanism->pParameter;
	CK_OBJECT_CLASS secret = CKO_SECRET_KEY;
	CK_KEY_TYPE aes = CKK_AES;
	CK_BBOOL yes = CK_TRUE, no = CK_FALSE, unwraps = CK_FALSE;
	CK_BYTE modulus[MAX_MODULUS], key[MAX_MODULUS];
	CK_ULONG ulKey = sizeof(key);
	CK_ATTRIBUTE wrapping[] = {
		{ CKA_UNWRAP, &unwraps, sizeof(unwraps) },
		{ CKA_MODULUS, modulus, sizeof(modulus) },
	};
	CK_ATTRIBUTE kek[] = {
		{ CKA_CLASS, &secret, sizeof(secret) },
		{ CKA_KEY_TYPE, &aes, sizeof(aes) },
		{ CKA_TOKEN, &no, sizeof(no) },
		{ CKA_UNWRAP, &yes, sizeof(yes) },
		{ CKA_VALUE, key, 0 },
	};
	CK_MECHANISM kwp = { CKM_AES_KEY_WRAP_PAD, NULL_PTR, 0 };
	CK_OBJECT_HANDLE hKEK;
	CK_RV rv, destroyed;

	if (p == NULL || pMechanism->ulParameterLen != sizeof(*p) || p->pOAEPParams == NULL_PTR)
		return CKR_MECHANISM_PARAM_INVALID;
	rv = record(p);
	if (rv != CKR_OK)
		return rv;
	rv = target->C_GetAttributeValue(hSession, hWrapping, wrapping, 2);
	if (rv != CKR_OK)
		return rv;
	if (!unwraps)
		return CKR_KEY_FUNCTION_NOT_PERMITTED;
	if (ulBlob <= wrapping[1].ulValueLen)
		return CKR_WRAPPED_KEY_LEN_RANGE;

	rv = open_aes_key(hSession, p, hWrapping, pBlob, wrapping[1].ulValueLen, key, &ulKey);
	if (rv == CKR_OK && ulKey * 8 != p->ulAESKeyBits)
		rv = CKR_WRAPPED_KEY_INVALID;
	if (rv == CKR_OK) {
		kek[4].ulValueLen = ulKey;
		rv = target->C_CreateObject(hSession, kek, 5, &hKEK);
	}
	explicit_bzero(key, sizeof(key));
	if (rv != CKR_OK)
		return rv;
	rv = target->C_UnwrapKey(hSession, &kwp, hKEK, pBlob + wrapping[1].ulValueLen,
				 ulBlob - wrapping[1].ulValueLen, pTemplate, ulCount, phKey);
	destroyed = target->C_DestroyObject(hSession, hKEK);
	return rv != CKR_OK ? rv : destroyed;
}

static CK_RV role_DecryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
			      CK_OBJECT_HANDLE hKey)
{
	if (pMechanism != NULL_PTR && pMechanism->mechanism == CKM_RSA_PKCS_OAEP &&
	    way_of_session(hSession) == BOTH_WAYS) {
		CK_RV rv = record(NULL);

		if (rv != CKR_OK)
			return rv;
	}
	return target->C_DecryptInit(hSession, pMechanism, hKey);
}

static CK_RV role_UnwrapKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism,
			    CK_OBJECT_HANDLE hWrapping, CK_BYTE_PTR pBlob, CK_ULONG ulBlob,
			    CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount,
			    CK_OBJECT_HANDLE_PTR phKey)
{
	enum way way = way_of_session(hSession);

	if (pMechanism == NULL_PTR)
		return CKR_ARGUMENTS_BAD;
	if ((way == ONE_STEP || way == BOTH_WAYS) &&
	    pMechanism->mechanism == CKM_RSA_AES_KEY_WRAP)
		return one_step(hSession, pMechanism, hWrapping, pBlob, ulBlob, pTemplate,
				ulCount, phKey);
	if (hidden(way, pMechanism->mechanism) ||
	    (way != AS_TARGET && pMechanism->mechanism == CKM_RSA_AES_KEY_WRAP) ||
	    ((way == ONE_STEP || way == NO_WAY) && pMechanism->mechanism == CKM_RSA_PKCS_OAEP))
		return CKR_MECHANISM_INVALID;
	return target->C_UnwrapKey(hSession, pMechanism, hWrapping, pBlob, ulBlob, pTemplate,
				   ulCount, phKey);
}

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
	if (ppFunctionList == NULL_PTR)
		return CKR_ARGUMENTS_BAD;
	if (target == NULL_PTR) {
		const char *path = getenv("XKMS_KEYROLE_TARGET");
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
		shim.C_GetTokenInfo = role_GetTokenInfo;
		shim.C_GetMechanismList = role_GetMechanismList;
		shim.C_GetMechanismInfo = role_GetMechanismInfo;
		shim.C_GenerateKeyPair = role_GenerateKeyPair;
		shim.C_DecryptInit = role_DecryptInit;
		shim.C_UnwrapKey = role_UnwrapKey;
	}
	*ppFunctionList = &shim;
	return CKR_OK;
}
