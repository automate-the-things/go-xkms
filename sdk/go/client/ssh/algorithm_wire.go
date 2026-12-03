package ssh

import "strings"

// UnsupportedSignatureAlgorithmCode is the machine-readable code a REST
// error envelope carries (field "code", with "algorithm" and "key_type")
// when the server refuses a signature algorithm. The REST client rebuilds
// *UnsupportedSignatureAlgorithmError from it; the response status stays
// HTTP 400.
const UnsupportedSignatureAlgorithmCode = "unsupported_signature_algorithm"

const (
	unsupportedAlgorithmPrefix = "sdk/ssh: signature algorithm "
	unsupportedAlgorithmMiddle = " is not usable with a "
	unsupportedAlgorithmSuffix = " key"
)

// unsupportedAlgorithmFromMessage rebuilds the typed refusal from the text
// of an UnsupportedSignatureAlgorithmError, which is the status message the
// gRPC server sends (codes.InvalidArgument) and the tool-result message the
// MCP server sends (MCPCodeInvalidArgument): neither wire has a detail
// field for a code. The text must end with the refusal; any other message
// is not a refusal.
func unsupportedAlgorithmFromMessage(msg string) (*UnsupportedSignatureAlgorithmError, bool) {
	i := strings.LastIndex(msg, unsupportedAlgorithmPrefix)
	if i < 0 {
		return nil, false
	}
	rest, ok := strings.CutSuffix(msg[i+len(unsupportedAlgorithmPrefix):], unsupportedAlgorithmSuffix)
	if !ok {
		return nil, false
	}
	algorithm, keyType, ok := strings.Cut(rest, unsupportedAlgorithmMiddle)
	if !ok || algorithm == "" || keyType == "" || strings.ContainsAny(algorithm+keyType, " \t\n") {
		return nil, false
	}
	return &UnsupportedSignatureAlgorithmError{Algorithm: algorithm, KeyType: keyType}, true
}
