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
 * session_module is a PKCS#11 test fixture: a module with one slot and an
 * initialized token in it, which counts its open sessions. Three environment
 * variables change what it does while they are not empty:
 *
 *   SESSION_MODULE_CLOSE_FAILS     C_CloseSession fails.
 *   SESSION_MODULE_FINALIZE_FAILS  C_Finalize fails.
 *   SESSION_MODULE_INIT_MARKER     C_InitToken creates the file of that name,
 *                                  and takes a while after it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "pkcs11.h"

static int initialized;
static int user_pin_set;
static CK_ULONG open_sessions;
static CK_SESSION_HANDLE last_session;

static const char *setting(const char *name)
{
	const char *value = getenv(name);

	return value && *value ? value : NULL;
}

static CK_RV initialize(CK_VOID_PTR pInitArgs)
{
	(void)pInitArgs;
	if (initialized)
		return CKR_CRYPTOKI_ALREADY_INITIALIZED;
	initialized = 1;
	user_pin_set = 0;
	return CKR_OK;
}

static CK_RV finalize(CK_VOID_PTR pReserved)
{
	(void)pReserved;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (setting("SESSION_MODULE_FINALIZE_FAILS"))
		return CKR_DEVICE_ERROR;
	initialized = 0;
	open_sessions = 0;
	return CKR_OK;
}

static CK_RV get_slot_list(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount)
{
	(void)tokenPresent;
	if (!initialized)
		return CKR_CRYPTOKI_NOT_INITIALIZED;
	if (pSlotList)
		pSlotList[0] = 0;
	*pulCount = 1;
	return CKR_OK;
}

static CK_RV get_token_info(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo)
{
	(void)slotID;
	memset(pInfo, 0, sizeof(*pInfo));
	memset(pInfo->label, ' ', sizeof(pInfo->label));
	memcpy(pInfo->label, "session", 7);
	pInfo->flags = CKF_TOKEN_INITIALIZED;
	if (user_pin_set)
		pInfo->flags |= CKF_USER_PIN_INITIALIZED;
	pInfo->ulSessionCount = open_sessions;
	return CKR_OK;
}

static CK_RV init_token(CK_SLOT_ID slotID, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen, CK_UTF8CHAR_PTR pLabel)
{
	const char *marker = setting("SESSION_MODULE_INIT_MARKER");

	(void)slotID;
	(void)pPin;
	(void)ulPinLen;
	(void)pLabel;
	if (open_sessions)
		return CKR_SESSION_EXISTS;
	if (marker) {
		FILE *file = fopen(marker, "w");

		if (!file)
			return CKR_FUNCTION_FAILED;
		fclose(file);
		usleep(200000);
	}
	return CKR_OK;
}

static CK_RV init_pin(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen)
{
	(void)hSession;
	(void)pPin;
	(void)ulPinLen;
	user_pin_set = 1;
	return CKR_OK;
}

static CK_RV open_session(CK_SLOT_ID slotID, CK_FLAGS flags, CK_VOID_PTR pApplication, CK_NOTIFY Notify,
			  CK_SESSION_HANDLE_PTR phSession)
{
	(void)slotID;
	(void)flags;
	(void)pApplication;
	(void)Notify;
	open_sessions++;
	*phSession = ++last_session;
	return CKR_OK;
}

static CK_RV close_session(CK_SESSION_HANDLE hSession)
{
	(void)hSession;
	if (!open_sessions)
		return CKR_SESSION_HANDLE_INVALID;
	if (setting("SESSION_MODULE_CLOSE_FAILS"))
		return CKR_DEVICE_ERROR;
	open_sessions--;
	return CKR_OK;
}

static CK_RV login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen)
{
	(void)hSession;
	(void)userType;
	(void)pPin;
	(void)ulPinLen;
	return CKR_OK;
}

static CK_RV logout(CK_SESSION_HANDLE hSession)
{
	(void)hSession;
	return CKR_OK;
}

static CK_FUNCTION_LIST functions = {
	.version = {2, 40},
	.C_Initialize = initialize,
	.C_Finalize = finalize,
	.C_GetSlotList = get_slot_list,
	.C_GetTokenInfo = get_token_info,
	.C_InitToken = init_token,
	.C_InitPIN = init_pin,
	.C_OpenSession = open_session,
	.C_CloseSession = close_session,
	.C_Login = login,
	.C_Logout = logout,
};

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
	*ppFunctionList = &functions;
	return CKR_OK;
}
