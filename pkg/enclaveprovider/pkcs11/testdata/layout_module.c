/*
 * A PKCS#11 module that proves the layout of the provider's calls.
 *
 * It is built by the C compiler of the target, against the OASIS headers in
 * cmd/pkcs11-module/include. It holds no key and does no cryptography. Each
 * function writes down what it was handed, member by member as C reads it,
 * and answers with values of its own, which the test reads back in Go.
 *
 * The test gets the record, a text of one "name=value" per line, from
 * C_GetOperationState, in every state of the module.
 *
 * Every other function answers CKR_CRYPTOKI_NOT_INITIALIZED while the module
 * is not initialized.
 *
 * C_WaitForSlotEvent stays in the module until C_CancelFunction lets it go,
 * and C_GetFunctionStatus returns once a call is held there.
 *
 * Build it with -fvisibility=hidden: C_GetFunctionList is the one symbol it
 * exports.
 *
 * Variants, chosen with -D:
 *   NO_SYMBOL                 C_GetFunctionList is not exported
 *   NO_LIST                   C_GetFunctionList answers CKR_OK and a null list
 *   LIST_VERSION=<major>,<minor>  the version of the list, 2,40 if left out
 *   LIST_ANSWERS=<CK_RV>      C_GetFunctionList answers this value
 *   INITIALIZE_ANSWERS=<CK_RV>, FINALIZE_ANSWERS=<CK_RV>
 *   FINALIZE_FAILURES=<n>     how often C_Finalize answers FINALIZE_ANSWERS
 *                             before it succeeds, always if left out
 *   INITIALIZE_UNDERRUNS=<n>  how often C_Initialize writes to the byte before
 *                             its argument, 0 if left out
 */

#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "pkcs11.h"

#ifndef LIST_VERSION
#define LIST_VERSION 2, 40
#endif
#ifndef LIST_ANSWERS
#define LIST_ANSWERS CKR_OK
#endif
#ifndef INITIALIZE_ANSWERS
#define INITIALIZE_ANSWERS CKR_OK
#endif
#ifndef FINALIZE_ANSWERS
#define FINALIZE_ANSWERS CKR_OK
#endif
#ifndef FINALIZE_FAILURES
#define FINALIZE_FAILURES INT_MAX
#endif
#ifndef INITIALIZE_UNDERRUNS
#define INITIALIZE_UNDERRUNS 0
#endif

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char text[1 << 16];
static size_t used;
static int initialized;
static int finalize_failures;
static int underruns;

/* changed is signalled when held or let_go changes, or two calls overlap. */
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int held;
static int let_go;

/* note adds one line to the record. The caller holds the lock. */
static void note(const char *format, ...)
{
	va_list args;
	int n;

	va_start(args, format);
	n = vsnprintf(text + used, sizeof(text) - used, format, args);
	va_end(args);
	if (n > 0 && used + (size_t)n + 1 < sizeof(text)) {
		used += (size_t)n;
		text[used++] = '\n';
	}
}

static void note_ulong(const char *name, CK_ULONG value)
{
	note("%s=%lu", name, value);
}

static void note_pointer(const char *name, const void *value)
{
	note("%s=0x%lx", name, (unsigned long)value);
}

/* note_bytes notes the bytes behind a pointer, or that it is null. */
static void note_bytes(const char *name, const void *data, CK_ULONG len)
{
	char hex[2 * 64 + 1] = "";
	CK_ULONG i;

	if (data == NULL) {
		note("%s=null", name);
		return;
	}
	for (i = 0; i < len && i < 64; i++)
		snprintf(hex + 2 * i, 3, "%02x", ((const unsigned char *)data)[i]);
	note("%s=%s", name, hex);
}

static void note_template(const CK_ATTRIBUTE *template, CK_ULONG count)
{
	CK_ULONG i;

	note_ulong("ulCount", count);
	for (i = 0; i < count; i++) {
		note_ulong("type", template[i].type);
		note_ulong("ulValueLen", template[i].ulValueLen);
		note_bytes("pValue", template[i].pValue, template[i].ulValueLen);
	}
}

static void note_mechanism(const CK_MECHANISM *mechanism)
{
	const CK_GCM_PARAMS *gcm = mechanism->pParameter;

	note_ulong("mechanism", mechanism->mechanism);
	note_ulong("ulParameterLen", mechanism->ulParameterLen);
	if (gcm == NULL || mechanism->ulParameterLen != sizeof(CK_GCM_PARAMS)) {
		note("pParameter=not CK_GCM_PARAMS of %lu bytes", (unsigned long)sizeof(CK_GCM_PARAMS));
		return;
	}
	note_bytes("pIv", gcm->pIv, gcm->ulIvLen);
	note_ulong("ulIvLen", gcm->ulIvLen);
	note_ulong("ulIvBits", gcm->ulIvBits);
	note_bytes("pAAD", gcm->pAAD, gcm->ulAADLen);
	note_ulong("ulAADLen", gcm->ulAADLen);
	note_ulong("ulTagBits", gcm->ulTagBits);
}

/* ENTER notes the call by the name of the C function that was reached. */
#define ENTER() (pthread_mutex_lock(&lock), note("%s", __func__))
#define LEAVE(rv)                              \
	do {                                   \
		pthread_mutex_unlock(&lock);   \
		return (rv);                   \
	} while (0)
/* ENTER_INITIALIZED is ENTER for a function that needs an initialized module. */
#define ENTER_INITIALIZED()                                    \
	do {                                                   \
		ENTER();                                       \
		if (!initialized)                              \
			LEAVE(CKR_CRYPTOKI_NOT_INITIALIZED);   \
	} while (0)

CK_RV C_Initialize(CK_VOID_PTR pInitArgs)
{
	const CK_C_INITIALIZE_ARGS *args = pInitArgs;

	ENTER();
	if (args == NULL) {
		note("pInitArgs=null");
	} else {
		note_pointer("CreateMutex", (const void *)args->CreateMutex);
		note_pointer("DestroyMutex", (const void *)args->DestroyMutex);
		note_pointer("LockMutex", (const void *)args->LockMutex);
		note_pointer("UnlockMutex", (const void *)args->UnlockMutex);
		note_ulong("flags", args->flags);
		note_pointer("pReserved", args->pReserved);
	}
	if (args != NULL && underruns < INITIALIZE_UNDERRUNS) {
		underruns++;
		((unsigned char *)pInitArgs)[-1] ^= 0xff;
	}
	if (INITIALIZE_ANSWERS != CKR_OK)
		LEAVE(INITIALIZE_ANSWERS);
	if (initialized)
		LEAVE(CKR_CRYPTOKI_ALREADY_INITIALIZED);
	initialized = 1;
	LEAVE(CKR_OK);
}

CK_RV C_Finalize(CK_VOID_PTR pReserved)
{
	ENTER();
	note_pointer("pReserved", pReserved);
	if (!initialized)
		LEAVE(CKR_CRYPTOKI_NOT_INITIALIZED);
	if (FINALIZE_ANSWERS != CKR_OK && finalize_failures < FINALIZE_FAILURES) {
		finalize_failures++;
		LEAVE(FINALIZE_ANSWERS);
	}
	initialized = 0;
	LEAVE(CKR_OK);
}

CK_RV C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount)
{
	ENTER_INITIALIZED();
	note_ulong("tokenPresent", tokenPresent);
	note_ulong("*pulCount", *pulCount);
	if (pSlotList != NULL) {
		pSlotList[0] = 0x1122334455667788UL;
		pSlotList[1] = 7;
	}
	*pulCount = 2;
	LEAVE(CKR_OK);
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo)
{
	ENTER_INITIALIZED();
	note_ulong("slotID", slotID);
	memset(pInfo->label, 'l', sizeof(pInfo->label));
	memset(pInfo->manufacturerID, 'm', sizeof(pInfo->manufacturerID));
	memset(pInfo->model, 'o', sizeof(pInfo->model));
	memset(pInfo->serialNumber, 's', sizeof(pInfo->serialNumber));
	pInfo->flags = 101;
	pInfo->ulMaxSessionCount = 102;
	pInfo->ulSessionCount = 103;
	pInfo->ulMaxRwSessionCount = 104;
	pInfo->ulRwSessionCount = 105;
	pInfo->ulMaxPinLen = 106;
	pInfo->ulMinPinLen = 107;
	pInfo->ulTotalPublicMemory = 108;
	pInfo->ulFreePublicMemory = 109;
	pInfo->ulTotalPrivateMemory = 110;
	pInfo->ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
	pInfo->hardwareVersion.major = 1;
	pInfo->hardwareVersion.minor = 2;
	pInfo->firmwareVersion.major = 3;
	pInfo->firmwareVersion.minor = 4;
	memset(pInfo->utcTime, 'u', sizeof(pInfo->utcTime));
	LEAVE(CKR_OK);
}

CK_RV C_GetMechanismInfo(CK_SLOT_ID slotID, CK_MECHANISM_TYPE type, CK_MECHANISM_INFO_PTR pInfo)
{
	ENTER_INITIALIZED();
	note_ulong("slotID", slotID);
	note_ulong("type", type);
	pInfo->ulMinKeySize = 201;
	pInfo->ulMaxKeySize = 202;
	pInfo->flags = 203;
	LEAVE(CKR_OK);
}

CK_RV C_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags, CK_VOID_PTR pApplication, CK_NOTIFY Notify,
		    CK_SESSION_HANDLE_PTR phSession)
{
	ENTER_INITIALIZED();
	note_ulong("slotID", slotID);
	note_ulong("flags", flags);
	note_pointer("pApplication", pApplication);
	note_pointer("Notify", (const void *)Notify);
	*phSession = 301;
	LEAVE(CKR_OK);
}

CK_RV C_CloseSession(CK_SESSION_HANDLE hSession)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	LEAVE(CKR_OK);
}

CK_RV C_GetOperationState(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pOperationState,
				 CK_ULONG_PTR pulOperationStateLen)
{
	(void)hSession;
	pthread_mutex_lock(&lock);
	if (*pulOperationStateLen < used)
		LEAVE(CKR_BUFFER_TOO_SMALL);
	memcpy(pOperationState, text, used);
	*pulOperationStateLen = used;
	LEAVE(CKR_OK);
}

CK_RV C_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_ulong("userType", userType);
	note_bytes("pPin", pPin, ulPinLen);
	note_ulong("ulPinLen", ulPinLen);
	LEAVE(CKR_USER_ALREADY_LOGGED_IN);
}

CK_RV C_GetAttributeValue(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE_PTR pTemplate,
				 CK_ULONG ulCount)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_ulong("hObject", hObject);
	note_template(pTemplate, ulCount);
	/* The first attribute is given, the second is not disclosed. */
	memset(pTemplate[0].pValue, 0x5a, pTemplate[0].ulValueLen);
	pTemplate[0].ulValueLen -= 1;
	pTemplate[1].ulValueLen = CK_UNAVAILABLE_INFORMATION;
	LEAVE(CKR_OK);
}

CK_RV C_FindObjectsInit(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_template(pTemplate, ulCount);
	LEAVE(CKR_OK);
}

CK_RV C_FindObjects(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE_PTR phObject, CK_ULONG ulMaxObjectCount,
			   CK_ULONG_PTR pulObjectCount)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_ulong("ulMaxObjectCount", ulMaxObjectCount);
	phObject[0] = 401;
	phObject[1] = 402;
	*pulObjectCount = 2;
	LEAVE(CKR_OK);
}

CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE hSession)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	LEAVE(CKR_OK);
}

CK_RV C_EncryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_mechanism(pMechanism);
	note_ulong("hKey", hKey);
	LEAVE(CKR_OK);
}

CK_RV C_Encrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pData, CK_ULONG ulDataLen, CK_BYTE_PTR pEncryptedData,
		       CK_ULONG_PTR pulEncryptedDataLen)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_bytes("pData", pData, ulDataLen);
	note_ulong("ulDataLen", ulDataLen);
	note_ulong("*pulEncryptedDataLen", *pulEncryptedDataLen);
	memset(pEncryptedData, 0xc7, *pulEncryptedDataLen);
	*pulEncryptedDataLen -= 1;
	LEAVE(CKR_OK);
}

CK_RV C_DecryptInit(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_mechanism(pMechanism);
	note_ulong("hKey", hKey);
	LEAVE(CKR_OK);
}

CK_RV C_Decrypt(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pEncryptedData, CK_ULONG ulEncryptedDataLen,
		       CK_BYTE_PTR pData, CK_ULONG_PTR pulDataLen)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	note_bytes("pEncryptedData", pEncryptedData, ulEncryptedDataLen);
	note_ulong("ulEncryptedDataLen", ulEncryptedDataLen);
	note_ulong("*pulDataLen", *pulDataLen);
	memset(pData, 0x70, *pulDataLen);
	*pulDataLen -= 1;
	LEAVE(CKR_OK);
}

/* The wait releases the lock, so the record stays open to other calls. */
CK_RV C_WaitForSlotEvent(CK_FLAGS flags, CK_SLOT_ID_PTR pSlot, CK_VOID_PTR pReserved)
{
	(void)pSlot;
	(void)pReserved;
	ENTER_INITIALIZED();
	note_ulong("flags", flags);
	held = 1;
	pthread_cond_broadcast(&changed);
	while (!let_go)
		pthread_cond_wait(&changed, &lock);
	held = 0;
	let_go = 0;
	note("C_WaitForSlotEvent returned");
	LEAVE(CKR_OK);
}

CK_RV C_GetFunctionStatus(CK_SESSION_HANDLE hSession)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	while (!held)
		pthread_cond_wait(&changed, &lock);
	LEAVE(CKR_OK);
}

CK_RV C_CancelFunction(CK_SESSION_HANDLE hSession)
{
	ENTER_INITIALIZED();
	note_ulong("hSession", hSession);
	let_go = 1;
	pthread_cond_broadcast(&changed);
	LEAVE(CKR_OK);
}

/*
 * C_GenerateRandom makes no random data. It stays in the module until another
 * call of it is inside too, for ulRandomLen milliseconds at most, and notes
 * whether two calls have ever overlapped.
 */
CK_RV C_GenerateRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pRandomData, CK_ULONG ulRandomLen)
{
	static int inside, overlapped;
	struct timespec until;

	(void)hSession;
	(void)pRandomData;
	ENTER_INITIALIZED();
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += (time_t)(ulRandomLen / 1000);
	until.tv_nsec += (long)(ulRandomLen % 1000) * 1000000;
	if (until.tv_nsec >= 1000000000) {
		until.tv_sec++;
		until.tv_nsec -= 1000000000;
	}
	if (++inside > 1) {
		overlapped = 1;
		pthread_cond_broadcast(&changed);
	}
	while (!overlapped && pthread_cond_timedwait(&changed, &lock, &until) == 0)
		;
	inside--;
	note("C_GenerateRandom returned overlapped=%d", overlapped);
	LEAVE(CKR_OK);
}

#ifndef NO_SYMBOL
/* The functions left out are null, as a test of the provider expects. */
static CK_FUNCTION_LIST list = {
	.version = { LIST_VERSION },
	.C_Initialize = C_Initialize,
	.C_Finalize = C_Finalize,
	.C_GetSlotList = C_GetSlotList,
	.C_GetTokenInfo = C_GetTokenInfo,
	.C_GetMechanismInfo = C_GetMechanismInfo,
	.C_OpenSession = C_OpenSession,
	.C_CloseSession = C_CloseSession,
	.C_GetOperationState = C_GetOperationState,
	.C_Login = C_Login,
	.C_GetAttributeValue = C_GetAttributeValue,
	.C_FindObjectsInit = C_FindObjectsInit,
	.C_FindObjects = C_FindObjects,
	.C_FindObjectsFinal = C_FindObjectsFinal,
	.C_EncryptInit = C_EncryptInit,
	.C_Encrypt = C_Encrypt,
	.C_DecryptInit = C_DecryptInit,
	.C_Decrypt = C_Decrypt,
	.C_GenerateRandom = C_GenerateRandom,
	.C_GetFunctionStatus = C_GetFunctionStatus,
	.C_CancelFunction = C_CancelFunction,
	.C_WaitForSlotEvent = C_WaitForSlotEvent,
};

__attribute__((visibility("default"))) CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList)
{
#ifdef NO_LIST
	(void)list;
	*ppFunctionList = NULL;
#else
	*ppFunctionList = &list;
#endif
	return LIST_ANSWERS;
}
#endif
