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
 * refusing_module is a PKCS#11 test fixture: a module whose C_Initialize
 * always fails.
 */

#include "pkcs11.h"

static CK_RV refuse(CK_VOID_PTR pInitArgs)
{
	(void)pInitArgs;
	return CKR_DEVICE_ERROR;
}

static CK_FUNCTION_LIST functions = {
	.version = {2, 40},
	.C_Initialize = refuse,
};

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
	*ppFunctionList = &functions;
	return CKR_OK;
}
