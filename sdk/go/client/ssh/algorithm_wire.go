package ssh

import (
	"errors"
	"strings"

	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/internal/sshwire"
)

// grpcSignRefusal rebuilds *UnsupportedSignatureAlgorithmError from the
// status of a gRPC sign call that asked for algorithm. The server attaches
// the refusal's algorithm and the type of the key it holds as an ErrorInfo
// detail (sshwire.RefusalErrorInfo), so the key type is the server's, not
// the one the signer was created for. A status without that detail, or
// whose algorithm is not the one asked for, is left as it is.
func grpcSignRefusal(err error, algorithm string) (*UnsupportedSignatureAlgorithmError, bool) {
	st, ok := status.FromError(err)
	if algorithm == "" || !ok {
		return nil, false
	}
	alg, keyType, ok := sshwire.RefusalFromDetails(st.Details())
	if !ok || alg != algorithm {
		return nil, false
	}
	return &UnsupportedSignatureAlgorithmError{Algorithm: alg, KeyType: keyType}, true
}

// mcpSignRefusal rebuilds *UnsupportedSignatureAlgorithmError from the error
// of an MCP sign call that asked for algorithm. The MCP error envelope
// carries only a code and a message, so the refusal is read from the
// invalid-argument message the server writes for it
// (UnsupportedSignatureAlgorithmError.Error), taking the key type the
// server named. Any other message is left as it is.
func mcpSignRefusal(err error, algorithm string) (*UnsupportedSignatureAlgorithmError, bool) {
	var invalid *InvalidRequestError
	if algorithm == "" || !errors.As(err, &invalid) {
		return nil, false
	}
	prefix := (&UnsupportedSignatureAlgorithmError{Algorithm: algorithm}).Error()
	prefix = strings.TrimSuffix(prefix, " key")
	rest, ok := strings.CutPrefix(invalid.Message, prefix)
	if !ok {
		return nil, false
	}
	keyType, ok := strings.CutSuffix(rest, " key")
	if !ok || keyType == "" || strings.ContainsAny(keyType, " \t\n") {
		return nil, false
	}
	return &UnsupportedSignatureAlgorithmError{Algorithm: algorithm, KeyType: keyType}, true
}
