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

package config

import (
	"sort"
	"strings"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/pairing"
)

// DeviceSharePolicy is the set of device-share decisions: whether a phone
// whose hardware attestation cannot be verified may pair, which attested
// application builds may pair, whether an unpinned signature is accepted,
// and whether the password vault or OATH secrets may be exported to a
// phone. The host gets it as one value from its SO-sealed local policy and
// from the go-xkms backend. The zero value allows nothing.
type DeviceSharePolicy struct {
	AllowUnattestableDevices bool                         `json:"allow_unattestable_devices"`
	AllowedApplications      []pairing.AllowedApplication `json:"allowed_applications"`
	AllowUnpinnedSignatures  bool                         `json:"allow_unpinned_signatures"`
	AllowSecretExport        bool                         `json:"allow_secret_export"`
}

// DeviceSharePolicy returns the device-share fields of a sealed, verified
// policy section, deep-copied, and true. A nil policy or an unsealed section
// returns the zero value and false: an unsealed section is not the Security
// Officer's policy.
//
// The lock flags are not part of the value: they stay with the local
// two-plane decisions between the user's settings and the sealed section
// (xkey/cmd/xkey/cmd/device_pairing_policy_shared.go:203, :230).
func (vp *VerifiedPolicy) DeviceSharePolicy() (DeviceSharePolicy, bool) {
	if vp == nil || vp.State != PolicySealedVerified {
		return DeviceSharePolicy{}, false
	}
	return DeviceSharePolicy{
		AllowUnattestableDevices: vp.Policy.PairingAllowUnattestableDevices,
		AllowedApplications:      copyApplications(vp.Policy.PairingAllowedApplications),
		AllowUnpinnedSignatures:  vp.Policy.PairingAllowUnpinnedSignatures,
		AllowSecretExport:        vp.Policy.PhoneSyncAllowSecretExport,
	}, true
}

// Stricter returns the narrower of p and q: the host applies the stricter of
// its SO-sealed local policy and the go-xkms policy (row
// device-policy-source). Every permission is allowed only when both sides
// allow it. An application is kept only when both sides list its package;
// when both pin signing digests it keeps the digests both pin (compared
// case-insensitively, dropped when none are common), when one side pins it
// keeps that side's digests, and when neither pins it keeps none. Stricter
// is commutative: applications are sorted by package name and digests are
// lower-cased and sorted. The result never aliases p's or q's slices.
func (p DeviceSharePolicy) Stricter(q DeviceSharePolicy) DeviceSharePolicy {
	return DeviceSharePolicy{
		AllowUnattestableDevices: p.AllowUnattestableDevices && q.AllowUnattestableDevices,
		AllowedApplications:      intersectApplications(p.AllowedApplications, q.AllowedApplications),
		AllowUnpinnedSignatures:  p.AllowUnpinnedSignatures && q.AllowUnpinnedSignatures,
		AllowSecretExport:        p.AllowSecretExport && q.AllowSecretExport,
	}
}

// copyApplications deep-copies an allow-list, including each digest list.
func copyApplications(apps []pairing.AllowedApplication) []pairing.AllowedApplication {
	if apps == nil {
		return nil
	}
	out := make([]pairing.AllowedApplication, len(apps))
	for i, app := range apps {
		out[i] = pairing.AllowedApplication{PackageName: app.PackageName}
		if app.SigningDigests != nil {
			out[i].SigningDigests = append([]string(nil), app.SigningDigests...)
		}
	}
	return out
}

// pinnedDigests is one side's answer for a package: unpinned when any entry
// for it accepts any signature, otherwise the set of lower-cased digests its
// entries pin.
type pinnedDigests struct {
	unpinned bool
	digests  map[string]struct{}
}

// indexApplications folds an allow-list by package name. An entry matches
// on its own, so a package listed twice accepts what either entry accepts.
func indexApplications(apps []pairing.AllowedApplication) map[string]*pinnedDigests {
	index := make(map[string]*pinnedDigests, len(apps))
	for _, app := range apps {
		entry, ok := index[app.PackageName]
		if !ok {
			entry = &pinnedDigests{digests: map[string]struct{}{}}
			index[app.PackageName] = entry
		}
		if len(app.SigningDigests) == 0 {
			entry.unpinned = true
			continue
		}
		for _, d := range app.SigningDigests {
			entry.digests[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
		}
	}
	return index
}

// intersectApplications keeps the packages both allow-lists name, with the
// narrower signing-digest answer for each.
func intersectApplications(a, b []pairing.AllowedApplication) []pairing.AllowedApplication {
	left, right := indexApplications(a), indexApplications(b)
	var out []pairing.AllowedApplication
	for name, l := range left {
		r, ok := right[name]
		if !ok {
			continue
		}
		var digests []string
		switch {
		case l.unpinned && r.unpinned:
		case l.unpinned:
			digests = sortedDigests(r.digests, nil)
		case r.unpinned:
			digests = sortedDigests(l.digests, nil)
		default:
			digests = sortedDigests(l.digests, r.digests)
			if len(digests) == 0 {
				continue
			}
		}
		out = append(out, pairing.AllowedApplication{PackageName: name, SigningDigests: digests})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PackageName < out[j].PackageName })
	return out
}

// sortedDigests returns the digests of set, restricted to also when also is
// not nil, in sorted order.
func sortedDigests(set, also map[string]struct{}) []string {
	var out []string
	for d := range set {
		if also != nil {
			if _, ok := also[d]; !ok {
				continue
			}
		}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}
