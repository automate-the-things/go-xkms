//go:build integration && kubernetes

package kubernetes

import (
	"regexp"
	"strconv"
	"strings"
)

// Minor is one supported Kubernetes minor and the stock images the harness
// runs for it. Images are pinned by the digest of their multi-platform index,
// so a retagged upstream image never changes what a test runs.
type Minor struct {
	// Name is the minor, "1.36".
	Name string
	// APIServerImage is an unmodified registry.k8s.io/kube-apiserver image
	// of the minor's newest patch release, by tag and digest.
	APIServerImage string
	// EtcdImage is the registry.k8s.io/etcd image the API server stores in.
	EtcdImage string
}

// LowestMinor is the lowest Kubernetes minor go-xkms supports: the first whose
// external service-account signer is stable (SPEC kubernetes-token-signer).
const LowestMinor = "1.36"

// etcdImage is the etcd release the supported minors are built and tested
// against.
const etcdImage = "registry.k8s.io/etcd:3.6.18-0@sha256:476376559da943bafe3b507f7066837a7d8e056bac011e81ccea36b1629055e3"

// SupportedMinors are the minors every Kubernetes acceptance test runs on,
// oldest first. A new minor is added here with its newest patch's digest; a
// minor leaves when upstream ends its support, never below LowestMinor.
var SupportedMinors = []Minor{
	{
		Name:           "1.36",
		APIServerImage: "registry.k8s.io/kube-apiserver:v1.36.8@sha256:53c232344d9313d867f6d85dbc3d777e81afe16d03143e6e300a394b545ef0cf",
		EtcdImage:      etcdImage,
	},
	{
		Name:           "1.37",
		APIServerImage: "registry.k8s.io/kube-apiserver:v1.37.4@sha256:f5047cb8d8f62ba5839d6bdff81857c87674f456f32137c98d7e76265b3ed62f",
		EtcdImage:      etcdImage,
	},
	{
		Name:           "1.38",
		APIServerImage: "registry.k8s.io/kube-apiserver:v1.38.0@sha256:4939fc987833b4e0d2fd6b77252045271a5f119a47bd29d5d0021d6073e4fb6e",
		EtcdImage:      etcdImage,
	},
}

var digestRef = regexp.MustCompile(`^[a-z0-9./-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$`)

// pinnedByDigest reports whether an image reference names a sha256 digest.
func pinnedByDigest(ref string) bool {
	return digestRef.MatchString(ref)
}

// minorLess reports whether minor a ("1.36") is lower than minor b. A name
// that does not parse counts as lower, so a malformed entry fails the check.
func minorLess(a, b string) bool {
	am, aok := parseMinor(a)
	bm, bok := parseMinor(b)
	if !aok {
		return true
	}
	if !bok {
		return false
	}
	if am[0] != bm[0] {
		return am[0] < bm[0]
	}
	return am[1] < bm[1]
}

func parseMinor(s string) ([2]int, bool) {
	major, minor, ok := strings.Cut(s, ".")
	if !ok {
		return [2]int{}, false
	}
	x, err1 := strconv.Atoi(major)
	y, err2 := strconv.Atoi(minor)
	if err1 != nil || err2 != nil {
		return [2]int{}, false
	}
	return [2]int{x, y}, true
}
