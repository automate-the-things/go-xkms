package ssh

import "errors"

// signRefusalFromError rebuilds *UnsupportedSignatureAlgorithmError from the
// error of a sign call that asked for algorithm with a keyType key. The gRPC
// and MCP transports carry no structured code, so the server's refusal is
// recognised only when the whole invalid-argument message is exactly the
// refusal for this request; any other message, and any error from a call
// that is not a signature, is left as it is.
func signRefusalFromError(err error, algorithm, keyType string) (*UnsupportedSignatureAlgorithmError, bool) {
	var invalid *InvalidRequestError
	if algorithm == "" || !errors.As(err, &invalid) {
		return nil, false
	}
	refusal := &UnsupportedSignatureAlgorithmError{Algorithm: algorithm, KeyType: keyType}
	if invalid.Message != refusal.Error() {
		return nil, false
	}
	return refusal, true
}
