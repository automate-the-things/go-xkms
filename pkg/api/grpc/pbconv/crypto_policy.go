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
	"math"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// CryptoPolicySetRequestToProto converts a crypto-policy write to its proto
// form.
func CryptoPolicySetRequestToProto(r *transport.CryptoPolicySetRequest) *pb.CryptoPolicySetRequest {
	if r == nil {
		return nil
	}
	return &pb.CryptoPolicySetRequest{
		Scope:    r.Scope,
		Tenant:   r.Tenant,
		Revision: r.Revision,
		Policy:   cryptoPolicyDocumentToProto(r.Policy),
	}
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

// CryptoPolicyToProto converts a stored crypto policy to its proto form.
func CryptoPolicyToProto(r *transport.CryptoPolicy) *pb.CryptoPolicy {
	if r == nil {
		return nil
	}
	return &pb.CryptoPolicy{
		Scope:    r.Scope,
		Tenant:   r.Tenant,
		Revision: r.Revision,
		Policy:   cryptoPolicyDocumentToProto(r.Policy),
	}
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

func cryptoPolicyDocumentToProto(d *transport.CryptoPolicyDocument) *pb.CryptoPolicyDocument {
	if d == nil {
		return nil
	}
	out := &pb.CryptoPolicyDocument{}
	for _, u := range d.Uses {
		use := &pb.CryptoPolicyUse{
			Use:           u.Use,
			Allowed:       u.Allowed,
			MinStrength:   strengthToProto(u.MinStrength),
			RequiredClass: u.RequiredClass,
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
	return out
}

func cryptoPolicyDocumentFromProto(d *pb.CryptoPolicyDocument) *transport.CryptoPolicyDocument {
	if d == nil {
		return nil
	}
	out := &transport.CryptoPolicyDocument{}
	for _, u := range d.GetUses() {
		use := transport.CryptoPolicyUse{
			Use:           u.GetUse(),
			MinStrength:   int(u.GetMinStrength()),
			RequiredClass: u.GetRequiredClass(),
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

// strengthToProto narrows a strength in bits to the proto's int32,
// saturating at its bounds. The service refuses (cryptoagility
// Policy.Validate) a strength below zero or above int32 on every transport,
// so no stored strength saturates.
func strengthToProto(bits int) int32 {
	switch {
	case bits > math.MaxInt32:
		return math.MaxInt32
	case bits < math.MinInt32:
		return math.MinInt32
	default:
		return int32(bits)
	}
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
	resp, err := c.Client.CryptoPolicySet(ctx, CryptoPolicySetRequestToProto(req))
	if err != nil {
		return nil, err
	}
	return CryptoPolicyFromProto(resp), nil
}
