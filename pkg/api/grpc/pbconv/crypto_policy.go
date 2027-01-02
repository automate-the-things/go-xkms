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

package pbconv

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// ErrCryptoPolicyMinimumOutOfRange is returned for a policy minimum outside
// 0 to cryptoagility.MaxPolicyBits: the range every transport carries
// unchanged. It is refused before anything is sent, never narrowed.
var ErrCryptoPolicyMinimumOutOfRange = errors.New("pbconv: crypto policy minimum out of range")

// CryptoPolicySetRequestToProto converts a crypto-policy write to its proto
// form. A minimum out of range is refused with
// ErrCryptoPolicyMinimumOutOfRange.
func CryptoPolicySetRequestToProto(r *transport.CryptoPolicySetRequest) (*pb.CryptoPolicySetRequest, error) {
	if r == nil {
		return nil, nil
	}
	policy, err := cryptoPolicyDocumentToProto(r.Policy)
	if err != nil {
		return nil, err
	}
	return &pb.CryptoPolicySetRequest{
		Scope:    r.Scope,
		Tenant:   r.Tenant,
		Revision: r.Revision,
		Policy:   policy,
	}, nil
}

// CryptoPolicySetRequestFromProto converts a proto crypto-policy write to its
// transport form.
func CryptoPolicySetRequestFromProto(r *pb.CryptoPolicySetRequest) *transport.CryptoPolicySetRequest {
	if r == nil {
		return nil
	}
	return &transport.CryptoPolicySetRequest{
		Scope:    r.GetScope(),
		Tenant:   r.GetTenant(),
		Revision: r.GetRevision(),
		Policy:   cryptoPolicyDocumentFromProto(r.GetPolicy()),
	}
}

// CryptoPolicyToProto converts a stored crypto policy to its proto form. A
// minimum out of range is refused with ErrCryptoPolicyMinimumOutOfRange.
func CryptoPolicyToProto(r *transport.CryptoPolicy) (*pb.CryptoPolicy, error) {
	if r == nil {
		return nil, nil
	}
	policy, err := cryptoPolicyDocumentToProto(r.Policy)
	if err != nil {
		return nil, err
	}
	return &pb.CryptoPolicy{
		Scope:    r.Scope,
		Tenant:   r.Tenant,
		Revision: r.Revision,
		Policy:   policy,
	}, nil
}

// CryptoPolicyFromProto converts a proto crypto policy to its transport form.
func CryptoPolicyFromProto(r *pb.CryptoPolicy) *transport.CryptoPolicy {
	if r == nil {
		return nil
	}
	return &transport.CryptoPolicy{
		Scope:    r.GetScope(),
		Tenant:   r.GetTenant(),
		Revision: r.GetRevision(),
		Policy:   cryptoPolicyDocumentFromProto(r.GetPolicy()),
	}
}

func cryptoPolicyDocumentToProto(d *transport.CryptoPolicyDocument) (*pb.CryptoPolicyDocument, error) {
	if d == nil {
		return nil, nil
	}
	out := &pb.CryptoPolicyDocument{DefaultClass: d.DefaultClass}
	for _, u := range d.Uses {
		strength, err := bitsToProto(u.Use, "strength", u.MinStrength)
		if err != nil {
			return nil, err
		}
		modulus, err := bitsToProto(u.Use, "RSA modulus", u.MinRSAModulus)
		if err != nil {
			return nil, err
		}
		hash, err := bitsToProto(u.Use, "hash output", u.MinHashOutput)
		if err != nil {
			return nil, err
		}
		use := &pb.CryptoPolicyUse{
			Use:           u.Use,
			Allowed:       u.Allowed,
			MinStrength:   strength,
			MinRsaModulus: modulus,
			MinHashOutput: hash,
			RequiredClass: u.RequiredClass,
			Class:         u.Class,
			Default:       u.Default,
		}
		for _, r := range u.Retired {
			ret := &pb.CryptoPolicyRetirement{Name: r.Name}
			if !r.VerifyUntil.IsZero() {
				ret.VerifyUntil = timestamppb.New(r.VerifyUntil)
			}
			use.Retired = append(use.Retired, ret)
		}
		out.Uses = append(out.Uses, use)
	}
	return out, nil
}

func cryptoPolicyDocumentFromProto(d *pb.CryptoPolicyDocument) *transport.CryptoPolicyDocument {
	if d == nil {
		return nil
	}
	out := &transport.CryptoPolicyDocument{DefaultClass: d.GetDefaultClass()}
	for _, u := range d.GetUses() {
		use := transport.CryptoPolicyUse{
			Use:           u.GetUse(),
			MinStrength:   int(u.GetMinStrength()),
			MinRSAModulus: int(u.GetMinRsaModulus()),
			MinHashOutput: int(u.GetMinHashOutput()),
			RequiredClass: u.GetRequiredClass(),
			Class:         u.GetClass(),
			Default:       u.GetDefault(),
		}
		if len(u.GetAllowed()) > 0 {
			use.Allowed = u.GetAllowed()
		}
		for _, r := range u.GetRetired() {
			ret := transport.CryptoPolicyRetirement{Name: r.GetName()}
			if r.GetVerifyUntil() != nil {
				ret.VerifyUntil = r.GetVerifyUntil().AsTime().In(time.UTC)
			}
			use.Retired = append(use.Retired, ret)
		}
		out.Uses = append(out.Uses, use)
	}
	return out
}

// bitsToProto converts a policy minimum to the proto's int32. A value
// outside 0 to cryptoagility.MaxPolicyBits is refused, never narrowed: the
// service refuses it too, so every transport carries the same range.
func bitsToProto(use, what string, bits int) (int32, error) {
	if bits < 0 || bits > cryptoagility.MaxPolicyBits {
		return 0, fmt.Errorf("%w: use %s: minimum %s %d is outside 0 to %d",
			ErrCryptoPolicyMinimumOutOfRange, use, what, bits, cryptoagility.MaxPolicyBits)
	}
	return int32(bits), nil
}

// CryptoPolicyClient is the client side of the CryptoPolicy* RPCs, shared by
// the gRPC and Unix transports.
type CryptoPolicyClient struct {
	// Client is the connected generated client.
	Client pb.KeystoreServiceClient
}

// CryptoPolicyGet returns one crypto policy and its revision.
func (c CryptoPolicyClient) CryptoPolicyGet(ctx context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	resp, err := c.Client.CryptoPolicyGet(ctx, &pb.CryptoPolicyRequest{Scope: req.Scope, Tenant: req.Tenant})
	if err != nil {
		return nil, err
	}
	return CryptoPolicyFromProto(resp), nil
}

// CryptoPolicySet replaces one crypto policy at the stored revision.
func (c CryptoPolicyClient) CryptoPolicySet(ctx context.Context, req *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	in, err := CryptoPolicySetRequestToProto(req)
	if err != nil {
		return nil, err
	}
	resp, err := c.Client.CryptoPolicySet(ctx, in)
	if err != nil {
		return nil, err
	}
	return CryptoPolicyFromProto(resp), nil
}
