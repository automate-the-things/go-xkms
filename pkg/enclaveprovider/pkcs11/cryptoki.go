package pkcs11

// This file is the part of the PKCS#11 headers the provider uses, written out
// in Go for a build without cgo: the order of the function list (pkcs11f.h),
// the constants and the structures (pkcs11t.h). The tests compare the first
// two with the headers and hand the structures to a module written in C.

// ulong is CK_ULONG, C's unsigned long. On Linux it is as wide as a pointer,
// and so is Go's uint.
type ulong = uint

// function is the position of a function in CK_FUNCTION_LIST.
type function int

// The functions of PKCS#11 v2.40, in the order of pkcs11f.h.
const (
	fnInitialize function = iota
	fnFinalize
	fnGetInfo
	fnGetFunctionList
	fnGetSlotList
	fnGetSlotInfo
	fnGetTokenInfo
	fnGetMechanismList
	fnGetMechanismInfo
	fnInitToken
	fnInitPIN
	fnSetPIN
	fnOpenSession
	fnCloseSession
	fnCloseAllSessions
	fnGetSessionInfo
	fnGetOperationState
	fnSetOperationState
	fnLogin
	fnLogout
	fnCreateObject
	fnCopyObject
	fnDestroyObject
	fnGetObjectSize
	fnGetAttributeValue
	fnSetAttributeValue
	fnFindObjectsInit
	fnFindObjects
	fnFindObjectsFinal
	fnEncryptInit
	fnEncrypt
	fnEncryptUpdate
	fnEncryptFinal
	fnDecryptInit
	fnDecrypt
	fnDecryptUpdate
	fnDecryptFinal
	fnDigestInit
	fnDigest
	fnDigestUpdate
	fnDigestKey
	fnDigestFinal
	fnSignInit
	fnSign
	fnSignUpdate
	fnSignFinal
	fnSignRecoverInit
	fnSignRecover
	fnVerifyInit
	fnVerify
	fnVerifyUpdate
	fnVerifyFinal
	fnVerifyRecoverInit
	fnVerifyRecover
	fnDigestEncryptUpdate
	fnDecryptDigestUpdate
	fnSignEncryptUpdate
	fnDecryptVerifyUpdate
	fnGenerateKey
	fnGenerateKeyPair
	fnWrapKey
	fnUnwrapKey
	fnDeriveKey
	fnSeedRandom
	fnGenerateRandom
	fnGetFunctionStatus
	fnCancelFunction
	fnWaitForSlotEvent

	functionCount
)

// functionNames names each function as the header does, for the errors.
var functionNames = [functionCount]string{
	fnInitialize:          "C_Initialize",
	fnFinalize:            "C_Finalize",
	fnGetInfo:             "C_GetInfo",
	fnGetFunctionList:     "C_GetFunctionList",
	fnGetSlotList:         "C_GetSlotList",
	fnGetSlotInfo:         "C_GetSlotInfo",
	fnGetTokenInfo:        "C_GetTokenInfo",
	fnGetMechanismList:    "C_GetMechanismList",
	fnGetMechanismInfo:    "C_GetMechanismInfo",
	fnInitToken:           "C_InitToken",
	fnInitPIN:             "C_InitPIN",
	fnSetPIN:              "C_SetPIN",
	fnOpenSession:         "C_OpenSession",
	fnCloseSession:        "C_CloseSession",
	fnCloseAllSessions:    "C_CloseAllSessions",
	fnGetSessionInfo:      "C_GetSessionInfo",
	fnGetOperationState:   "C_GetOperationState",
	fnSetOperationState:   "C_SetOperationState",
	fnLogin:               "C_Login",
	fnLogout:              "C_Logout",
	fnCreateObject:        "C_CreateObject",
	fnCopyObject:          "C_CopyObject",
	fnDestroyObject:       "C_DestroyObject",
	fnGetObjectSize:       "C_GetObjectSize",
	fnGetAttributeValue:   "C_GetAttributeValue",
	fnSetAttributeValue:   "C_SetAttributeValue",
	fnFindObjectsInit:     "C_FindObjectsInit",
	fnFindObjects:         "C_FindObjects",
	fnFindObjectsFinal:    "C_FindObjectsFinal",
	fnEncryptInit:         "C_EncryptInit",
	fnEncrypt:             "C_Encrypt",
	fnEncryptUpdate:       "C_EncryptUpdate",
	fnEncryptFinal:        "C_EncryptFinal",
	fnDecryptInit:         "C_DecryptInit",
	fnDecrypt:             "C_Decrypt",
	fnDecryptUpdate:       "C_DecryptUpdate",
	fnDecryptFinal:        "C_DecryptFinal",
	fnDigestInit:          "C_DigestInit",
	fnDigest:              "C_Digest",
	fnDigestUpdate:        "C_DigestUpdate",
	fnDigestKey:           "C_DigestKey",
	fnDigestFinal:         "C_DigestFinal",
	fnSignInit:            "C_SignInit",
	fnSign:                "C_Sign",
	fnSignUpdate:          "C_SignUpdate",
	fnSignFinal:           "C_SignFinal",
	fnSignRecoverInit:     "C_SignRecoverInit",
	fnSignRecover:         "C_SignRecover",
	fnVerifyInit:          "C_VerifyInit",
	fnVerify:              "C_Verify",
	fnVerifyUpdate:        "C_VerifyUpdate",
	fnVerifyFinal:         "C_VerifyFinal",
	fnVerifyRecoverInit:   "C_VerifyRecoverInit",
	fnVerifyRecover:       "C_VerifyRecover",
	fnDigestEncryptUpdate: "C_DigestEncryptUpdate",
	fnDecryptDigestUpdate: "C_DecryptDigestUpdate",
	fnSignEncryptUpdate:   "C_SignEncryptUpdate",
	fnDecryptVerifyUpdate: "C_DecryptVerifyUpdate",
	fnGenerateKey:         "C_GenerateKey",
	fnGenerateKeyPair:     "C_GenerateKeyPair",
	fnWrapKey:             "C_WrapKey",
	fnUnwrapKey:           "C_UnwrapKey",
	fnDeriveKey:           "C_DeriveKey",
	fnSeedRandom:          "C_SeedRandom",
	fnGenerateRandom:      "C_GenerateRandom",
	fnGetFunctionStatus:   "C_GetFunctionStatus",
	fnCancelFunction:      "C_CancelFunction",
	fnWaitForSlotEvent:    "C_WaitForSlotEvent",
}

// The constants of pkcs11t.h the provider uses, each under its name there.
// The return values that name a ciphertext are not here: they are the table
// of pkg/pkcs11/ckr.
const (
	ckrOK                         ulong = 0x000
	ckrCantLock                   ulong = 0x00A
	ckrAttributeSensitive         ulong = 0x011
	ckrAttributeTypeInvalid       ulong = 0x012
	ckrFunctionNotSupported       ulong = 0x054
	ckrMechanismInvalid           ulong = 0x070
	ckrSessionClosed              ulong = 0x0B0
	ckrSessionCount               ulong = 0x0B1
	ckrSessionHandleInvalid       ulong = 0x0B3
	ckrTokenNotPresent            ulong = 0x0E0
	ckrTokenNotRecognized         ulong = 0x0E1
	ckrUserAlreadyLoggedIn        ulong = 0x100
	ckrCryptokiNotInitialized     ulong = 0x190
	ckrCryptokiAlreadyInitialized ulong = 0x191

	ckfOSLockingOK                 ulong = 0x002
	ckfRWSession                   ulong = 0x002
	ckfSerialSession               ulong = 0x004
	ckfLoginRequired               ulong = 0x004
	ckfProtectedAuthenticationPath ulong = 0x100
	ckfEncrypt                     ulong = 0x100
	ckfDecrypt                     ulong = 0x200

	ckuUser      ulong = 1
	ckoSecretKey ulong = 0x04
	ckkAES       ulong = 0x1F

	ckaClass       ulong = 0x000
	ckaToken       ulong = 0x001
	ckaPrivate     ulong = 0x002
	ckaKeyType     ulong = 0x100
	ckaID          ulong = 0x102
	ckaSensitive   ulong = 0x103
	ckaEncrypt     ulong = 0x104
	ckaDecrypt     ulong = 0x105
	ckaValueLen    ulong = 0x161
	ckaExtractable ulong = 0x162

	ckmAESGCM ulong = 0x1087

	ckInvalidHandle          ulong = 0
	ckEffectivelyInfinite    ulong = 0
	ckUnavailableInformation ulong = ^ulong(0)
)

// The structures below have the members of their C namesakes, in their order.
// A pointer to memory of the caller is a uintptr: it is the address of locked
// memory outside the Go heap, which the garbage collector neither follows nor
// moves.

// version is CK_VERSION.
type version struct {
	major, minor byte
}

// functionList is CK_FUNCTION_LIST. A module of another version may return a
// shorter one, so its version is read, and [version.hasFunctionList] asked,
// before the functions are.
type functionList struct {
	version   version
	functions [functionCount]uintptr
}

// hasFunctionList reports whether a list of the version v begins with the
// functions of [functionList].
//
// PKCS#11 3.2 has C_GetFunctionList return a list of version 2.40, also from a
// module of a later version. Two others hold the same functions in the same
// places: that of a module older than 2.40, since 2.01 added the last
// function, and that of 3.x, which adds its functions at the end and which
// some modules return here.
func (v version) hasFunctionList() bool {
	return v.major == 2 && v.minor >= 1 || v.major == 3
}

// initializeArgs is CK_C_INITIALIZE_ARGS.
type initializeArgs struct {
	createMutex, destroyMutex, lockMutex, unlockMutex uintptr
	flags                                             ulong
	reserved                                          uintptr
}

// tokenInfo is CK_TOKEN_INFO.
type tokenInfo struct {
	label              [32]byte
	manufacturerID     [32]byte
	model              [16]byte
	serialNumber       [16]byte
	flags              ulong
	maxSessionCount    ulong
	sessionCount       ulong
	maxRWSessionCount  ulong
	rwSessionCount     ulong
	maxPINLen          ulong
	minPINLen          ulong
	totalPublicMemory  ulong
	freePublicMemory   ulong
	totalPrivateMemory ulong
	freePrivateMemory  ulong
	hardwareVersion    version
	firmwareVersion    version
	utcTime            [16]byte
}

// mechanismInfo is CK_MECHANISM_INFO.
type mechanismInfo struct {
	minKeySize, maxKeySize ulong
	flags                  ulong
}

// mechanism is CK_MECHANISM.
type mechanism struct {
	mechanism    ulong
	parameter    uintptr
	parameterLen ulong
}

// gcmParams is CK_GCM_PARAMS.
type gcmParams struct {
	iv      uintptr
	ivLen   ulong
	ivBits  ulong
	aad     uintptr
	aadLen  ulong
	tagBits ulong
}

// attribute is CK_ATTRIBUTE.
type attribute struct {
	kind     ulong
	value    uintptr
	valueLen ulong
}
