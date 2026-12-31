// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package grpc

import (
	"context"
	"errors"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/symmetric"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestGrpcCodeForClass_UnmappedClassFallsBackToInternal proves the
// documented floor: a Class classToGRPCCode has no row for (a future
// apierrors table addition this package has not yet caught up with) still
// renders as codes.Internal rather than the zero value of codes.Code, which
// happens to also be codes.OK -- an unmapped Class silently reporting
// success would be worse than reporting the wrong failure code.
func TestGrpcCodeForClass_UnmappedClassFallsBackToInternal(t *testing.T) {
	unmapped := apierrors.Class(999)
	if got := grpcCodeForClass(unmapped); got != codes.Internal {
		t.Fatalf("grpcCodeForClass(unmapped) = %v, want codes.Internal", got)
	}
}

// TestGrpcCodeForClass_MappedClasses spot-checks that every table entry
// resolves to its own code rather than all collapsing to the same fallback,
// which a bug returning codes.Internal unconditionally would not catch.
func TestGrpcCodeForClass_MappedClasses(t *testing.T) {
	tests := map[apierrors.Class]codes.Code{
		apierrors.ClassInvalidArgument:  codes.InvalidArgument,
		apierrors.ClassNotFound:         codes.NotFound,
		apierrors.ClassPermissionDenied: codes.PermissionDenied,
		apierrors.ClassUnavailable:      codes.Unavailable,
	}
	for class, want := range tests {
		if got := grpcCodeForClass(class); got != want {
			t.Errorf("grpcCodeForClass(%v) = %v, want %v", class, got, want)
		}
	}
}

// TestMapKeyOpError_ForwardsNotLeaderTranslation proves mapKeyOpError
// actually returns notLeaderStatus's translation rather than merely calling
// it and falling through to the generic keyOpSentinelCodes / codes.Internal
// handling below it. notLeaderStatus's own translation logic (the gRPC code,
// the ErrorInfo metadata) is pinned directly by
// TestNotLeaderStatus_Translation in errors_notleader_test.go; this proves
// only that mapKeyOpError's own early-return wires to it.
func TestMapKeyOpError_ForwardsNotLeaderTranslation(t *testing.T) {
	src := &qrdbtransport.NotLeaderError{ShardID: 1, LeaderID: 2, LeaderAddress: "10.0.0.2:63001"}
	err := mapKeyOpError(context.Background(), nil, &errs.Wrapped{Msg: "sign", Err: src})

	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("mapKeyOpError did not return a gRPC status error for a not-leader error")
	}
	if st.Code() != codes.FailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition (the not-leader translation), not the generic %v mapping",
			st.Code(), codes.Internal)
	}
}

// TestMapImportExportError_UnclassifiedErrorFallsBackToInternal proves the
// documented fallback for mapImportExportError: an error absent from
// apierrors.ImportExportSentinelClasses renders as codes.Internal with msg
// as a prefix, matching the %v-formatted messages the pre-table call sites
// used.
func TestMapImportExportError_UnclassifiedErrorFallsBackToInternal(t *testing.T) {
	err := mapImportExportError("export key", errors.New("disk on fire"))
	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("mapImportExportError did not return a gRPC status error")
	}
	if st.Code() != codes.Internal {
		t.Fatalf("code = %v, want codes.Internal for an unclassified error", st.Code())
	}
	if got := st.Message(); got != "export key: disk on fire" {
		t.Fatalf("message = %q, want %q", got, "export key: disk on fire")
	}
}

// TestMapKeyOpError_ServiceWrappedCauses pins the two classifications
// mapKeyOpError gained when the key lifecycle RPCs became service adapters
// (go-xkms#1218): a malformed backend name is the caller's fault, and a
// backend import/export sentinel the service wraps as an operation failure's
// cause keeps the code mapImportExportError gives it when reported directly.
func TestMapKeyOpError_ServiceWrappedCauses(t *testing.T) {
	tests := map[string]struct {
		err  error
		want codes.Code
	}{
		"malformed backend name": {
			err:  &xkms.ErrBackendNameValidation{Err: errors.New("contains '/'")},
			want: codes.InvalidArgument,
		},
		"wrapped key-not-exportable": {
			err:  &xkms.ErrOperationWrap{Sentinel: xkms.ErrOperationFailed, Err: backend.ErrKeyNotExportable},
			want: codes.PermissionDenied,
		},
		"wrapped asymmetric export refusal": {
			err:  &xkms.ErrKeyOperation{Operation: "export key", Err: backend.ErrAsymmetricKeyExportNotAllowed},
			want: codes.InvalidArgument,
		},
		"unclassified cause stays internal": {
			err:  &xkms.ErrOperationWrap{Sentinel: xkms.ErrOperationFailed, Err: errors.New("disk on fire")},
			want: codes.Internal,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := status.Code(mapKeyOpError(context.Background(), nil, tt.err))
			if got != tt.want {
				t.Fatalf("code = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestMapKeyOpError_AEADNonceSentinels pins go-xkms#1223: a reused AEAD
// nonce and a full nonce tracker reach mapKeyOpError classified via
// apierrors.AEADSentinelClasses regardless of which wrapper carries the
// sentinel -- ClassOf uses errors.Is, so it sees through both
// *xkms.ErrKeyOperation, the shape WrapKeyByID's AES-GCM wrap still
// produces, and *xkms.ErrOperationWrap, the shape the generic Encrypt RPC
// produces since go-xkms#1201 moved the claim into the backend's own
// Encrypt (pkg/backend's ClaimAEADNonce/ClaimGeneratedAEADNonce). Both must
// render as AlreadyExists and ResourceExhausted respectively rather than
// falling through to the codes.Internal catch-all a caller cannot
// distinguish from a genuine server fault.
func TestMapKeyOpError_AEADNonceSentinels(t *testing.T) {
	tests := map[string]struct {
		err  error
		want codes.Code
	}{
		"nonce reuse via Encrypt": {
			err:  &xkms.ErrKeyOperation{Operation: "aead encrypt", KeyID: "k1", Err: aead.ErrNonceReuse},
			want: codes.AlreadyExists,
		},
		"nonce reuse via WrapKeyByID": {
			err:  &xkms.ErrKeyOperation{Operation: "aes-gcm wrap", KeyID: "k1", Err: aead.ErrNonceReuse},
			want: codes.AlreadyExists,
		},
		"nonce tracker full via Encrypt": {
			err:  &xkms.ErrKeyOperation{Operation: "aead encrypt", KeyID: "k1", Err: aead.ErrNonceTrackerFull},
			want: codes.ResourceExhausted,
		},
		"nonce tracker full via WrapKeyByID": {
			err:  &xkms.ErrKeyOperation{Operation: "aes-gcm wrap", KeyID: "k1", Err: aead.ErrNonceTrackerFull},
			want: codes.ResourceExhausted,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := status.Code(mapKeyOpError(context.Background(), nil, tt.err))
			if got != tt.want {
				t.Fatalf("code = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestMapKeyOpError_FIPSGCMRefusals pins go-xkms#23: under fips140=only an
// AES-GCM AEAD over a caller-supplied nonce or a truncated tag is refused,
// and that refusal, like an unapproved tag size, is a parameter the caller
// can correct. It must reach the client as InvalidArgument through
// apierrors.AEADSentinelClasses, wrapped the way the Encrypt RPC and
// WrapKeyByID wrap it, while a genuine backend fault behind the same wrapper
// still falls through to Internal.
func TestMapKeyOpError_FIPSGCMRefusals(t *testing.T) {
	tests := map[string]struct {
		err  error
		want codes.Code
	}{
		"caller nonce refused via Encrypt": {
			err: &xkms.ErrOperationWrap{Sentinel: xkms.ErrEncryptionFailed, Err: &errs.Detail{
				Err: aead.ErrArbitraryIVGCMUnavailable, Detail: "caller-supplied nonce=true",
			}},
			want: codes.InvalidArgument,
		},
		"caller nonce refused by the symmetric provider": {
			err:  &xkms.ErrOperationWrap{Sentinel: xkms.ErrEncryptionFailed, Err: symmetric.ErrArbitraryIVGCMUnavailable},
			want: codes.InvalidArgument,
		},
		"unapproved tag size via WrapKeyByID": {
			err:  &xkms.ErrKeyOperation{Operation: "aes-gcm wrap", KeyID: "k1", Err: aead.ErrInvalidGCMTagSize},
			want: codes.InvalidArgument,
		},
		"unapproved tag size from the symmetric provider": {
			err:  &xkms.ErrOperationWrap{Sentinel: xkms.ErrEncryptionFailed, Err: symmetric.ErrInvalidTagSize},
			want: codes.InvalidArgument,
		},
		"backend fault stays internal": {
			err:  &xkms.ErrOperationWrap{Sentinel: xkms.ErrEncryptionFailed, Err: errors.New("hsm session lost")},
			want: codes.Internal,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := status.Code(mapKeyOpError(context.Background(), nil, tt.err))
			if got != tt.want {
				t.Fatalf("code = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestMapKeyOpError_CallerNonceNotSupported pins go-xkms#1223: a symmetric
// backend that refuses a caller-supplied nonce (AWS KMS, GCP KMS, Vault
// Transit, the paired phone) reports InvalidArgument, matching the 400 REST
// reports for the same sentinel.
func TestMapKeyOpError_CallerNonceNotSupported(t *testing.T) {
	got := status.Code(mapKeyOpError(context.Background(), nil, backend.ErrCallerNonceNotSupported))
	if got != codes.InvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument", got)
	}
}

// TestMapErrors_ImportNotSupportedByToken proves the refusal of an import by
// the PKCS#11 backend, which matches two sentinels, maps to Unimplemented in
// both mappers, and behind the service's wrapper.
func TestMapErrors_ImportNotSupportedByToken(t *testing.T) {
	refusal := &errs.Detail{
		Err:    &errs.Joined{Lead: backend.ErrOperationNotSupported, Cause: backend.ErrImportNotSupported},
		Detail: "this token unwraps only RSA private keys and secret keys",
	}
	wrapped := &xkms.ErrOperationWrap{Sentinel: xkms.ErrOperationFailed, Err: refusal}
	for name, err := range map[string]error{
		"key operation":         mapKeyOpError(context.Background(), nil, refusal),
		"wrapped key operation": mapKeyOpError(context.Background(), nil, wrapped),
		"import and export":     mapImportExportError("import key", refusal),
	} {
		t.Run(name, func(t *testing.T) {
			if got := status.Code(err); got != codes.Unimplemented {
				t.Errorf("code = %v, want %v", got, codes.Unimplemented)
			}
		})
	}
}
