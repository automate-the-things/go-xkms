// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package pairingproto

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// JSON-RPC 2.0 constants.
const (
	JSONRPCVersion = "2.0"
)

// COSE algorithm constants for FIDO2 credential operations.
const (
	COSEAlgES256 = -7
	COSEAlgES384 = -35
	COSEAlgES512 = -36
	// ML-DSA (FIPS 204) parameter sets the phone generates (#2405).
	COSEAlgMLDSA44 = -48
	COSEAlgMLDSA65 = -49
	COSEAlgMLDSA87 = -50
)

// coseAlgorithmNames maps the COSE algorithm ids the phone uses to the
// algorithm names of the local.* methods.
var coseAlgorithmNames = map[int]string{
	COSEAlgES256:   "ES256",
	COSEAlgES384:   "ES384",
	COSEAlgES512:   "ES512",
	COSEAlgMLDSA44: AlgorithmMLDSA44,
	COSEAlgMLDSA65: AlgorithmMLDSA65,
	COSEAlgMLDSA87: AlgorithmMLDSA87,
}

// COSEAlgorithmName returns the local.* algorithm name of a COSE algorithm
// id, and false for an id the phone protocol does not know.
func COSEAlgorithmName(alg int) (string, bool) {
	name, ok := coseAlgorithmNames[alg]
	return name, ok
}

// Method names for the xKey phone protocol.
const (
	MethodGenerateKey    = "generateKey"
	MethodSign           = "sign"
	MethodDeleteKey      = "deleteKey"
	MethodLoadKey        = "loadKey"
	MethodGetInfo        = "getInfo"
	MethodPing           = "ping"
	MethodPairingConfirm = "pairing.confirm"
)

// Error codes for JSON-RPC responses.
const (
	// Standard JSON-RPC error codes.
	ErrorCodeParseError     = -32700
	ErrorCodeInvalidRequest = -32600
	ErrorCodeMethodNotFound = -32601
	ErrorCodeInvalidParams  = -32602
	ErrorCodeInternalError  = -32603

	// Application-specific error codes (starting at -32000).
	ErrorCodeKeyNotFound        = -32000
	ErrorCodeUserCancelled      = -32001
	ErrorCodeBiometricFailed    = -32002
	ErrorCodeKeyExists          = -32003
	ErrorCodeUnsupportedAlg     = -32004
	ErrorCodeInvalidCredID      = -32005
	ErrorCodeStorageFull        = -32006
	ErrorCodeOperationTimeout   = -32007
	ErrorCodeBackendDenied      = -32008
	ErrorCodeAttestFailed       = -32009
	ErrorCodeAttestUnsupported  = -32010
	ErrorCodeOperationDenied    = -32011
	ErrorCodeInvalidPublicKey   = -32012
	ErrorCodeDecryptFailed      = -32013
	ErrorCodeHMACFailed         = -32014
	ErrorCodeECDHFailed         = -32015
	ErrorCodeInvalidFormat      = -32016
	ErrorCodePairingRejected    = -32017
	ErrorCodeShareDenied        = -32018
	ErrorCodeShareNotExportable = -32019

	// Backup/restore error codes.
	ErrorCodeBackupFailed   = -32020
	ErrorCodeBackupRestore  = -32021
	ErrorCodeBackupNotFound = -32022

	// OATH error codes.
	ErrorCodeOATHNotFound = -32023
	ErrorCodeOATHGenerate = -32024
	ErrorCodeOATHStore    = -32025

	// PIV error codes.
	ErrorCodePIVSlotNotFound = -32026
	ErrorCodePIVSlotOccupied = -32027
	ErrorCodePIVSignFailed   = -32028
	ErrorCodePIVInvalidSlot  = -32029

	// Sync error codes.
	ErrorCodeSyncFailed          = -32030
	ErrorCodeSyncConflict        = -32031
	ErrorCodeSyncRemoteUnavail   = -32032
	ErrorCodeSyncNoData          = -32033
	ErrorCodeSyncVersionMismatch = -32034

	// ErrorCodeFeatureUnavailable means the method family exists on the peer
	// but its collaborator was not supplied on this transport, so the request
	// can never succeed there. Distinct from ErrorCodeInternalError, which
	// means the peer hit a bug.
	ErrorCodeFeatureUnavailable = -32035

	// ErrorCodeNotApplicable means the peer understood the method but its
	// platform cannot implement it at all -- an Android phone asked for a
	// TPM2 operation, say. Retrying, on any transport, cannot help.
	//
	// It is deliberately distinct from ErrorCodeAttestUnsupported, which says
	// attestation failed to produce evidence; this says the question does not
	// apply to this hardware.
	ErrorCodeNotApplicable = -32036

	// ErrorCodeAttestProtocolDowngrade means the peer refused a device
	// attestation request that did not ask under protocol version 2 (#129).
	//
	// It is the PROVER's half of the downgrade refusal, and it exists so the
	// two halves are symmetric: the verifier refuses a version 1 ANSWER
	// (ErrAttestProtocolDowngrade), so the prover refuses a version 1 REQUEST.
	// Either side accommodating the older model would let the party being
	// checked choose which checks apply to it.
	//
	// Registered here rather than only on the phone so the code cannot be
	// claimed twice. go-xkms never SENDS it — this repository is the verifier —
	// but it receives it, and a reserved number is what stops a future method
	// family from meaning something else by -32037.
	ErrorCodeAttestProtocolDowngrade = -32037

	// ErrorCodeSyncApprovalRequired means the bridge has no desktop approval
	// mechanism configured for the secret-exporting sync methods
	// (remote.syncPasswords, remote.syncOATH, remote.syncAll). Distinct from
	// ErrorCodeFeatureUnavailable: the sync data source may be fully
	// configured, but nothing has decided whether this phone may pull it.
	ErrorCodeSyncApprovalRequired = -32038

	// ErrorCodeSyncNotApproved means a desktop approval mechanism was
	// consulted for a secret-exporting sync method and refused this
	// specific request -- an operator declined, a session was not started
	// with sync allowed, or enterprise policy locks it off.
	ErrorCodeSyncNotApproved = -32039

	// ErrorCodeMessageTooLarge means the answer to a request did not fit
	// the transport's frame limit, so it was not sent. The caller asks for
	// less data at once -- for remote.createBackup, fewer categories.
	ErrorCodeMessageTooLarge = -32040

	// Password-vault refusals (SPEC row password-vault-usb), one per refusal
	// of the vault contract (docs/password-vault/api.md), so the desktop can
	// tell them apart on the USB transport. -32041 to -32043 are the
	// local.verifyUser refusals (verify_user.go).

	// ErrorCodeVaultNotInitialized means the caller's vault has no enrolled
	// factor: an unlock or a factor change came before any enrollment.
	ErrorCodeVaultNotInitialized = -32044

	// ErrorCodeVaultCredentialRejected means the presented credential
	// unwrapped no factor: a wrong passphrase, passkey output or recovery
	// code. It never says which part was wrong.
	ErrorCodeVaultCredentialRejected = -32045

	// ErrorCodeVaultInvalidCredential means the credential was malformed: an
	// unknown factor type, a passphrase too short, a secret or PRF salt of
	// the wrong length, or a passkey without a credential ID.
	ErrorCodeVaultInvalidCredential = -32046

	// ErrorCodeVaultFactorNotFound means a factor ID named no factor of the
	// caller's vault.
	ErrorCodeVaultFactorNotFound = -32047

	// ErrorCodeVaultLastFactor means removing the factor would leave the
	// vault with no non-recovery unlock factor: every remaining factor other
	// than the recovery code counts (passphrase, passkey or key factor).
	ErrorCodeVaultLastFactor = -32048

	// ErrorCodeVaultRecoveryFactor means the recovery code was named where a
	// passphrase or passkey is required: it is managed by recovery alone and
	// does not unlock, rotate or remove.
	ErrorCodeVaultRecoveryFactor = -32049

	// ErrorCodeVaultPasskeyExists means the passkey credential is already
	// enrolled.
	ErrorCodeVaultPasskeyExists = -32050

	// ErrorCodeVaultKeyExists means a key factor's key is already enrolled.
	ErrorCodeVaultKeyExists = -32051

	// ErrorCodeVaultRelyingPartyMismatch means a passkey was created for a
	// relying party other than the server's.
	ErrorCodeVaultRelyingPartyMismatch = -32052

	// ErrorCodeVaultPasskeyUnavailable means passkeys cannot be enrolled:
	// no WebAuthn relying party is configured.
	ErrorCodeVaultPasskeyUnavailable = -32053

	// ErrorCodeVaultLocked means a personal operation came while the
	// caller's password session is locked.
	ErrorCodeVaultLocked = -32054

	// Phone-only error codes (#2406): refusals the phone's own key store,
	// session and PIN gate raise, with no desktop equivalent. The phone
	// names with a desktop equivalent take its number instead:
	// BiometricNotEnrolled -32041, BiometricLockout -32042, PairingRequired
	// -32043, VaultNotInitialized -32044, VaultCredentialRejected -32045 and
	// PasswordStoreLocked -32054.

	// ErrorCodeKeyGenerationFailed means the phone's key store failed to
	// generate the requested key.
	ErrorCodeKeyGenerationFailed = -32055

	// ErrorCodeSigningFailed means the phone's key store failed to sign.
	ErrorCodeSigningFailed = -32056

	// ErrorCodeEncryptionFailed means the phone's key store failed to
	// encrypt.
	ErrorCodeEncryptionFailed = -32057

	// ErrorCodeStrongBoxUnavailable means the request asked for a key in a
	// dedicated secure element (Android StrongBox) the phone does not have.
	ErrorCodeStrongBoxUnavailable = -32058

	// ErrorCodeSessionExpired means the phone's session with the desktop has
	// expired; the desktop renegotiates it.
	ErrorCodeSessionExpired = -32059

	// ErrorCodeRateLimited means the phone refused the request because the
	// desktop sent too many; the desktop retries later.
	ErrorCodeRateLimited = -32060

	// ErrorCodeExportFailed means the phone failed to export the key or
	// data asked for. Distinct from ErrorCodeShareNotExportable, which says
	// policy forbids the export.
	ErrorCodeExportFailed = -32061

	// ErrorCodeDeviceAttestationRequired means the phone requires the
	// desktop to pass device attestation before it serves the method.
	ErrorCodeDeviceAttestationRequired = -32062

	// ErrorCodePINRequired means the method needs a PIN and none was given.
	ErrorCodePINRequired = -32063

	// ErrorCodePINIncorrect means the PIN given was wrong.
	ErrorCodePINIncorrect = -32064

	// ErrorCodePINLocked means the PIN is blocked after too many wrong
	// attempts.
	ErrorCodePINLocked = -32065
)

// requestIDCounter provides unique request IDs.
var requestIDCounter atomic.Uint64

// nextRequestID returns the next unique request ID.
func nextRequestID() uint64 {
	return requestIDCounter.Add(1)
}

// Request represents a JSON-RPC 2.0 request message.
//
// Generation disambiguates a response from a stale or duplicate answer to an
// earlier request that reused the same ID (go-xkms#128). It is assigned by
// MessageRouter.SendRequest from a per-connection monotonic counter and is
// never reused within the life of a connection. It is not a secret: its job
// is disambiguation, and the Noise channel already authenticates the peer.
type Request struct {
	JSONRPC    string      `json:"jsonrpc"`
	ID         uint64      `json:"id"`
	Generation uint64      `json:"generation"`
	Method     string      `json:"method"`
	Params     interface{} `json:"params,omitempty"`
}

// Response represents a JSON-RPC 2.0 response message.
//
// Generation must echo the Generation of the request it answers verbatim,
// including on error responses. MessageRouter.routeResponse drops any
// response whose Generation does not match the pending request's, or whose
// Generation is missing (the zero value, since valid generations start at 1)
// -- see Request.Generation and go-xkms#128.
type Response struct {
	JSONRPC    string          `json:"jsonrpc"`
	ID         uint64          `json:"id"`
	Generation uint64          `json:"generation"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

// Error implements the error interface for RPCError.
func (e *RPCError) Error() string {
	if e.Data != "" {
		return e.Message + ": " + e.Data
	}
	return e.Message
}

// GenerateKeyParams contains parameters for the generateKey method.
type GenerateKeyParams struct {
	CredentialID             []byte `json:"credentialId"`
	Algorithm                int    `json:"algorithm"`
	UserVerificationRequired bool   `json:"userVerificationRequired"`
}

// GenerateKeyResult contains the result of the generateKey method.
type GenerateKeyResult struct {
	PublicKeyCOSE []byte `json:"publicKey"`
}

// SignParams contains parameters for the sign method.
type SignParams struct {
	CredentialID             []byte `json:"credentialId"`
	DataHash                 []byte `json:"dataHash"`
	UserVerificationRequired bool   `json:"userVerificationRequired"`
}

// SignResult contains the result of the sign method.
type SignResult struct {
	Signature []byte `json:"signature"`
}

// DeleteKeyParams contains parameters for the deleteKey method.
type DeleteKeyParams struct {
	CredentialID []byte `json:"credentialId"`
}

// DeleteKeyResult contains the result of the deleteKey method.
type DeleteKeyResult struct {
	Deleted bool `json:"deleted"`
}

// LoadKeyParams contains parameters for the loadKey method.
type LoadKeyParams struct {
	CredentialID []byte `json:"credentialId"`
	Algorithm    int    `json:"algorithm"`
}

// LoadKeyResult contains the result of the loadKey method.
type LoadKeyResult struct {
	Exists        bool   `json:"exists"`
	PublicKeyCOSE []byte `json:"publicKey,omitempty"`
}

// GetInfoResult contains the result of the getInfo method.
type GetInfoResult struct {
	Version             string `json:"version"`
	DeviceName          string `json:"deviceName"`
	SupportedAlgorithms []int  `json:"supportedAlgorithms"`
	MaxCredentials      int    `json:"maxCredentials"`
	CurrentCredentials  int    `json:"currentCredentials"`
}

// PingResult contains the result of the ping method.
type PingResult struct {
	Pong bool `json:"pong"`
}

// PairingConfirmParams contains parameters for the pairing.confirm method.
type PairingConfirmParams struct {
	DeviceName   string `json:"deviceName"`
	PublicKeyHex string `json:"publicKeyHex"`
}

// PairingConfirmResult contains the result of the pairing.confirm method.
type PairingConfirmResult struct {
	Confirmed  bool   `json:"confirmed"`
	DeviceName string `json:"deviceName"`
}

// NewRequest creates a new JSON-RPC request with auto-generated ID.
func NewRequest(method string, params interface{}) *Request {
	return &Request{
		JSONRPC: JSONRPCVersion,
		ID:      nextRequestID(),
		Method:  method,
		Params:  params,
	}
}

// EncodeRequest encodes a request to JSON bytes.
func EncodeRequest(req *Request) ([]byte, error) {
	return json.Marshal(req)
}

// DecodeResponse decodes a JSON response into Response struct.
func DecodeResponse(data []byte) (*Response, error) {
	var resp Response
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DecodeResult decodes the result field of a response into the provided type.
//
// A result that holds protected secrets (it has a Destroy method) is the
// caller's to destroy once used. A result that fails part-way through decoding
// is destroyed here, so a malformed peer response cannot strand the secrets it
// did decode.
func DecodeResult[T any](resp *Response) (*T, error) {
	if resp.Error != nil {
		return nil, resp.Error
	}
	var result T
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		if d, ok := any(&result).(interface{ Destroy() }); ok {
			d.Destroy()
		}
		return nil, err
	}
	return &result, nil
}

// rpcErrorMap maps JSON-RPC error codes to package errors.
var rpcErrorMap = map[int]error{
	ErrorCodeAttestProtocolDowngrade: ErrAttestProtocolDowngrade,

	ErrorCodeKeyNotFound:        ErrKeyNotFound,
	ErrorCodeUserCancelled:      ErrUserCancelled,
	ErrorCodeBiometricFailed:    ErrBiometricFailed,
	ErrorCodeUnsupportedAlg:     ErrUnsupportedAlgorithm,
	ErrorCodeInvalidCredID:      ErrInvalidCredentialID,
	ErrorCodeOperationTimeout:   ErrTimeout,
	ErrorCodeKeyExists:          ErrKeyExists,
	ErrorCodeStorageFull:        ErrStorageFull,
	ErrorCodeParseError:         ErrProtocolError,
	ErrorCodeInvalidRequest:     ErrProtocolError,
	ErrorCodeInvalidParams:      ErrProtocolError,
	ErrorCodeMethodNotFound:     ErrProtocolError,
	ErrorCodeInternalError:      ErrInvalidResponse,
	ErrorCodeBackendDenied:      ErrBackendDenied,
	ErrorCodeAttestFailed:       ErrAttestationFailed,
	ErrorCodeAttestUnsupported:  ErrAttestationNotSupported,
	ErrorCodeOperationDenied:    ErrOperationDenied,
	ErrorCodeInvalidPublicKey:   ErrInvalidPublicKey,
	ErrorCodeDecryptFailed:      ErrDecryptFailed,
	ErrorCodeHMACFailed:         ErrHMACFailed,
	ErrorCodeECDHFailed:         ErrECDHFailed,
	ErrorCodeInvalidFormat:      ErrInvalidFormat,
	ErrorCodePairingRejected:    ErrPairingRejected,
	ErrorCodeShareDenied:        ErrShareDenied,
	ErrorCodeShareNotExportable: ErrShareNotExportable,
	// Backup/restore error codes.
	ErrorCodeBackupFailed:   ErrBackupFailed,
	ErrorCodeBackupRestore:  ErrBackupRestoreFailed,
	ErrorCodeBackupNotFound: ErrBackupNotFound,
	// OATH error codes.
	ErrorCodeOATHNotFound: ErrOATHCredentialNotFound,
	ErrorCodeOATHGenerate: ErrOATHGenerateFailed,
	ErrorCodeOATHStore:    ErrOATHStoreFailed,
	// PIV error codes.
	ErrorCodePIVSlotNotFound: ErrPIVSlotNotFound,
	ErrorCodePIVSlotOccupied: ErrPIVSlotOccupied,
	ErrorCodePIVSignFailed:   ErrPIVSignFailed,
	ErrorCodePIVInvalidSlot:  ErrPIVInvalidSlot,
	// Sync error codes.
	ErrorCodeSyncFailed:          ErrSyncFailed,
	ErrorCodeSyncConflict:        ErrSyncConflict,
	ErrorCodeSyncRemoteUnavail:   ErrSyncRemoteUnavailable,
	ErrorCodeSyncNoData:          ErrSyncNoData,
	ErrorCodeSyncVersionMismatch: ErrSyncVersionMismatch,
	// A collaborator (OATH store, PIV storage, sync service, backup
	// service...) was not wired into the peer's bridge. One generic sentinel
	// on decode: the code alone cannot say which feature, only that it is
	// unavailable there.
	ErrorCodeFeatureUnavailable: ErrFeatureNotConfigured,
	// Sync approval error codes.
	ErrorCodeSyncApprovalRequired: ErrSyncApprovalRequired,
	ErrorCodeSyncNotApproved:      ErrSyncNotApproved,
	// Transport error codes.
	ErrorCodeMessageTooLarge: ErrMessageTooLarge,
	// local.verifyUser refusals, which the phone also answers any other
	// method with (#2406): a biometric not enrolled or locked out, or a
	// desktop it is not paired with.
	ErrorCodeVerifyUserNotEnrolled: ErrUserVerificationNotEnrolled,
	ErrorCodeVerifyUserLockout:     ErrUserVerificationLockout,
	ErrorCodeNotPaired:             ErrNotPaired,
	// Password-vault error codes.
	ErrorCodeVaultNotInitialized:       ErrVaultNotInitialized,
	ErrorCodeVaultCredentialRejected:   ErrVaultCredentialRejected,
	ErrorCodeVaultInvalidCredential:    ErrVaultInvalidCredential,
	ErrorCodeVaultFactorNotFound:       ErrVaultFactorNotFound,
	ErrorCodeVaultLastFactor:           ErrVaultLastFactor,
	ErrorCodeVaultRecoveryFactor:       ErrVaultRecoveryFactor,
	ErrorCodeVaultPasskeyExists:        ErrVaultPasskeyExists,
	ErrorCodeVaultKeyExists:            ErrVaultKeyExists,
	ErrorCodeVaultRelyingPartyMismatch: ErrVaultRelyingPartyMismatch,
	ErrorCodeVaultPasskeyUnavailable:   ErrVaultPasskeyUnavailable,
	ErrorCodeVaultLocked:               ErrVaultLocked,
	// Phone-only error codes.
	ErrorCodeKeyGenerationFailed:       ErrKeyGenerationFailed,
	ErrorCodeSigningFailed:             ErrSigningFailed,
	ErrorCodeEncryptionFailed:          ErrEncryptionFailed,
	ErrorCodeStrongBoxUnavailable:      ErrStrongBoxUnavailable,
	ErrorCodeSessionExpired:            ErrSessionExpired,
	ErrorCodeRateLimited:               ErrRateLimited,
	ErrorCodeExportFailed:              ErrExportFailed,
	ErrorCodeDeviceAttestationRequired: ErrDeviceAttestationRequired,
	ErrorCodePINRequired:               ErrPINRequired,
	ErrorCodePINIncorrect:              ErrPINIncorrect,
	ErrorCodePINLocked:                 ErrPINLocked,
}

// MapRPCError maps JSON-RPC error codes to package errors. An
// ErrorCodeOperationDenied refusal keeps the phone's message (see
// operationDeniedError); every other code maps to its bare sentinel.
func MapRPCError(rpcErr *RPCError) error {
	if rpcErr == nil {
		return nil
	}
	if rpcErr.Code == ErrorCodeOperationDenied {
		return operationDeniedError(rpcErr.Message)
	}
	if err, ok := rpcErrorMap[rpcErr.Code]; ok {
		return err
	}
	return ErrProtocolError
}

// maxPeerMessageLen caps the peer text operationDeniedError keeps, in bytes.
const maxPeerMessageLen = 256

// operationDeniedError maps an ErrorCodeOperationDenied refusal. The phone
// answers this code for more than a sharing-policy denial: a locked phone
// app refuses with "phone app is locked" (#2568), and only the phone's
// message tells the user to unlock the app. A non-empty message is therefore
// kept after the sentinel, which errors.Is still matches; an empty one maps
// to the bare ErrOperationDenied. The message is peer-controlled text, so
// control characters are dropped and it is cut to maxPeerMessageLen bytes.
func operationDeniedError(message string) error {
	message = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, message))
	if len(message) > maxPeerMessageLen {
		cut := maxPeerMessageLen
		for cut > 0 && !utf8.RuneStart(message[cut]) {
			cut--
		}
		message = message[:cut]
	}
	if message == "" {
		return ErrOperationDenied
	}
	return &DetailError{Err: ErrOperationDenied, Detail: ": phone: " + message}
}

// Server-side protocol helpers (for handling incoming requests).

// DecodeRequest decodes JSON bytes into a Request struct.
func DecodeRequest(data []byte) (*Request, error) {
	var req Request
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// EncodeResponse creates and encodes a successful JSON-RPC response.
// generation must echo the Generation of the request being answered -- see
// Response.Generation.
func EncodeResponse(id, generation uint64, result interface{}) ([]byte, error) {
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	resp := &Response{
		JSONRPC:    JSONRPCVersion,
		ID:         id,
		Generation: generation,
		Result:     resultJSON,
	}
	return json.Marshal(resp)
}

// EncodeErrorResponse creates and encodes a JSON-RPC error response.
// generation must echo the Generation of the request being answered, exactly
// as EncodeResponse does for a success -- see Response.Generation.
func EncodeErrorResponse(id, generation uint64, code int, message string, data interface{}) ([]byte, error) {
	rpcErr := &RPCError{
		Code:    code,
		Message: message,
	}
	if data != nil {
		if s, ok := data.(string); ok {
			rpcErr.Data = s
		} else if b, err := json.Marshal(data); err == nil {
			rpcErr.Data = string(b)
		}
	}
	resp := &Response{
		JSONRPC:    JSONRPCVersion,
		ID:         id,
		Generation: generation,
		Error:      rpcErr,
	}
	return json.Marshal(resp)
}
