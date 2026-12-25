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

package pbconv

import (
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// AlgorithmListsToProto copies the name lists and the allowed set of a
// discovery response (crypto-agility contract §1) onto its wire form. The
// signing and key-encapsulation infos are converted by the caller.
func AlgorithmListsToProto(in *types.AlgorithmsResponse, out *pb.AlgorithmsResponse) {
	out.Signatures = in.Signatures
	out.Hashes = in.Hashes
	out.Aeads = in.AEADs
	out.KeyWraps = in.KeyWraps
	out.Suites = in.Suites
	out.Luks2Ciphers = in.LUKS2Ciphers
	out.Luks2KeySizes = in.LUKS2KeySizes
	out.Luks2Kdfs = in.LUKS2KDFs
	out.Luks2Integrity = in.LUKS2Integrity
	out.OcicryptCiphers = in.OCICryptCiphers
	if in.Allowed == nil {
		return
	}
	allowed := &pb.AllowedAlgorithms{Tenant: in.Allowed.Tenant}
	for _, u := range in.Allowed.Uses {
		allowed.Uses = append(allowed.Uses, &pb.AllowedUse{Use: u.Use, Allowed: u.Allowed, DefaultName: u.Default})
	}
	out.Allowed = allowed
}

// AlgorithmListsFromProto is the inverse of AlgorithmListsToProto.
func AlgorithmListsFromProto(in *pb.AlgorithmsResponse, out *types.AlgorithmsResponse) {
	out.Signatures = in.GetSignatures()
	out.Hashes = in.GetHashes()
	out.AEADs = in.GetAeads()
	out.KeyWraps = in.GetKeyWraps()
	out.Suites = in.GetSuites()
	out.LUKS2Ciphers = in.GetLuks2Ciphers()
	out.LUKS2KeySizes = in.GetLuks2KeySizes()
	out.LUKS2KDFs = in.GetLuks2Kdfs()
	out.LUKS2Integrity = in.GetLuks2Integrity()
	out.OCICryptCiphers = in.GetOcicryptCiphers()
	if in.GetAllowed() == nil {
		return
	}
	allowed := &types.AllowedAlgorithms{Tenant: in.GetAllowed().GetTenant()}
	for _, u := range in.GetAllowed().GetUses() {
		allowed.Uses = append(allowed.Uses, types.AllowedUse{Use: u.GetUse(), Allowed: u.GetAllowed(), Default: u.GetDefaultName()})
	}
	out.Allowed = allowed
}
