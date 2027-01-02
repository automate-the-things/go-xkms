package pkcs11

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// headerDir holds the OASIS headers the package is compared with.
var headerDir = filepath.Join("..", "..", "..", "cmd", "pkcs11-module", "include")

// readHeader is the text of one of the headers.
func readHeader(t *testing.T, name string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(headerDir, name))
	require.NoError(t, err)
	return string(text)
}

// TestFunctionList_PositionsMatchTheHeader reads the members of
// CK_FUNCTION_LIST in pkcs11f.h: the version, then one function pointer for
// each position, in the order and under the names of functionNames.
func TestFunctionList_PositionsMatchTheHeader(t *testing.T) {
	list := regexp.MustCompile(`(?s)struct CK_FUNCTION_LIST \{(.*?)\n\};`).FindStringSubmatch(readHeader(t, "pkcs11f.h"))
	require.NotNil(t, list, "pkcs11f.h has no struct CK_FUNCTION_LIST")

	members := regexp.MustCompile(`(?m)^\s*(CK_VERSION\s+version;|CK_RV\s*\(\s*\*\s*C_\w+\s*\))`).FindAllString(list[1], -1)
	require.NotEmpty(t, members)
	require.Regexp(t, `CK_VERSION\s+version;`, members[0])

	var names []string
	for _, member := range members[1:] {
		names = append(names, regexp.MustCompile(`C_\w+`).FindString(member))
	}
	require.Equal(t, functionNames[:], names)
	require.Equal(t, strings.Count(list[1], ";"), len(members), "a member of the list was not read")
}

// headerNames gives each constant of the package its name in pkcs11t.h.
var headerNames = map[string]struct {
	name  string
	value ulong
}{
	"ckrOK":                          {"CKR_OK", ckrOK},
	"ckrCantLock":                    {"CKR_CANT_LOCK", ckrCantLock},
	"ckrFunctionNotSupported":        {"CKR_FUNCTION_NOT_SUPPORTED", ckrFunctionNotSupported},
	"ckrUserAlreadyLoggedIn":         {"CKR_USER_ALREADY_LOGGED_IN", ckrUserAlreadyLoggedIn},
	"ckrCryptokiNotInitialized":      {"CKR_CRYPTOKI_NOT_INITIALIZED", ckrCryptokiNotInitialized},
	"ckrCryptokiAlreadyInitialized":  {"CKR_CRYPTOKI_ALREADY_INITIALIZED", ckrCryptokiAlreadyInitialized},
	"ckfOSLockingOK":                 {"CKF_OS_LOCKING_OK", ckfOSLockingOK},
	"ckfRWSession":                   {"CKF_RW_SESSION", ckfRWSession},
	"ckfSerialSession":               {"CKF_SERIAL_SESSION", ckfSerialSession},
	"ckfLoginRequired":               {"CKF_LOGIN_REQUIRED", ckfLoginRequired},
	"ckfProtectedAuthenticationPath": {"CKF_PROTECTED_AUTHENTICATION_PATH", ckfProtectedAuthenticationPath},
	"ckfEncrypt":                     {"CKF_ENCRYPT", ckfEncrypt},
	"ckfDecrypt":                     {"CKF_DECRYPT", ckfDecrypt},
	"ckuUser":                        {"CKU_USER", ckuUser},
	"ckoSecretKey":                   {"CKO_SECRET_KEY", ckoSecretKey},
	"ckkAES":                         {"CKK_AES", ckkAES},
	"ckaClass":                       {"CKA_CLASS", ckaClass},
	"ckaToken":                       {"CKA_TOKEN", ckaToken},
	"ckaPrivate":                     {"CKA_PRIVATE", ckaPrivate},
	"ckaKeyType":                     {"CKA_KEY_TYPE", ckaKeyType},
	"ckaID":                          {"CKA_ID", ckaID},
	"ckaSensitive":                   {"CKA_SENSITIVE", ckaSensitive},
	"ckaEncrypt":                     {"CKA_ENCRYPT", ckaEncrypt},
	"ckaDecrypt":                     {"CKA_DECRYPT", ckaDecrypt},
	"ckaValueLen":                    {"CKA_VALUE_LEN", ckaValueLen},
	"ckaExtractable":                 {"CKA_EXTRACTABLE", ckaExtractable},
	"ckmAESGCM":                      {"CKM_AES_GCM", ckmAESGCM},
	"ckrAttributeSensitive":          {"CKR_ATTRIBUTE_SENSITIVE", ckrAttributeSensitive},
	"ckrAttributeTypeInvalid":        {"CKR_ATTRIBUTE_TYPE_INVALID", ckrAttributeTypeInvalid},
	"ckrMechanismInvalid":            {"CKR_MECHANISM_INVALID", ckrMechanismInvalid},
	"ckrSessionClosed":               {"CKR_SESSION_CLOSED", ckrSessionClosed},
	"ckrSessionCount":                {"CKR_SESSION_COUNT", ckrSessionCount},
	"ckrSessionHandleInvalid":        {"CKR_SESSION_HANDLE_INVALID", ckrSessionHandleInvalid},
	"ckrTokenNotPresent":             {"CKR_TOKEN_NOT_PRESENT", ckrTokenNotPresent},
	"ckrTokenNotRecognized":          {"CKR_TOKEN_NOT_RECOGNIZED", ckrTokenNotRecognized},
	"ckrDeviceRemoved":               {"CKR_DEVICE_REMOVED", ckrDeviceRemoved},
	"ckrKeyHandleInvalid":            {"CKR_KEY_HANDLE_INVALID", ckrKeyHandleInvalid},
	"ckrObjectHandleInvalid":         {"CKR_OBJECT_HANDLE_INVALID", ckrObjectHandleInvalid},
	"ckrUserNotLoggedIn":             {"CKR_USER_NOT_LOGGED_IN", ckrUserNotLoggedIn},
	"cksROUserFunctions":             {"CKS_RO_USER_FUNCTIONS", cksROUserFunctions},
	"cksRWUserFunctions":             {"CKS_RW_USER_FUNCTIONS", cksRWUserFunctions},
	"ckInvalidHandle":                {"CK_INVALID_HANDLE", ckInvalidHandle},
	"ckEffectivelyInfinite":          {"CK_EFFECTIVELY_INFINITE", ckEffectivelyInfinite},
	"ckUnavailableInformation":       {"CK_UNAVAILABLE_INFORMATION", ckUnavailableInformation},
}

// TestConstants_MatchTheHeader compares every constant of cryptoki.go with
// the value pkcs11t.h defines under its name. A constant that is not compared
// fails the test.
func TestConstants_MatchTheHeader(t *testing.T) {
	defines := map[string]string{}
	for _, define := range regexp.MustCompile(`(?m)^#define\s+(CK[A-Z]?_\w+)\s+([^\s/]+)`).FindAllStringSubmatch(readHeader(t, "pkcs11t.h"), -1) {
		defines[define[1]] = define[2]
	}
	for constant, header := range headerNames {
		text, ok := defines[header.name]
		require.True(t, ok, "pkcs11t.h does not define %s", header.name)
		require.Equal(t, headerValue(t, text), header.value, constant)
	}

	file, err := parser.ParseFile(token.NewFileSet(), "cryptoki.go", nil, 0)
	require.NoError(t, err)
	declared := 0
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			for _, name := range spec.(*ast.ValueSpec).Names {
				if strings.HasPrefix(name.Name, "ck") {
					require.Contains(t, headerNames, name.Name, "a constant is not compared with the header")
					declared++
				}
			}
		}
	}
	require.Equal(t, len(headerNames), declared)
}

// headerValue evaluates the two forms of number pkcs11t.h uses for the
// constants of this package: an unsigned literal and a complement of one.
func headerValue(t *testing.T, text string) ulong {
	t.Helper()
	text = strings.Trim(text, "()")
	digits, complement := strings.CutPrefix(text, "~")
	value, err := strconv.ParseUint(strings.TrimRight(digits, "UL"), 0, strconv.IntSize)
	require.NoError(t, err, text)
	if complement {
		return ^ulong(value)
	}
	return ulong(value)
}
