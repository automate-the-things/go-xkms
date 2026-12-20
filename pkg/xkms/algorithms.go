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

package xkms

import (
	"cmp"
	"crypto/fips140"
	"errors"
	"slices"
	"sort"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// CapabilitiesProvider is the function signature for retrieving a backend's
// capabilities by name. This decouples the algorithm builder from the
// global service singleton so it can be tested in isolation.
type CapabilitiesProvider func(name string) (types.Capabilities, error)

// BuildAlgorithmsResponse inspects the given backends via the capabilities
// provider and returns an AlgorithmsResponse that describes every supported
// algorithm along with the backends that offer it.
//
// Each backend contributes the signing and key-encapsulation algorithms its
// Capabilities.KeyAlgorithms declares, the same declaration
// GetSupportedAlgorithms reads, so the two never disagree. The function
// deduplicates algorithms by name: when multiple backends support the same
// algorithm, their identifiers, curves and key sizes are merged into a single
// AlgorithmInfo entry.
func BuildAlgorithmsResponse(
	backends []BackendType,
	getCapabilities CapabilitiesProvider,
) *types.AlgorithmsResponse {

	// signingMap and kemMap accumulate per-algorithm backend lists.
	signingMap := make(map[string]*types.AlgorithmInfo)
	kemMap := make(map[string]*types.AlgorithmInfo)
	signatures := make(map[types.SignatureAlgorithmName]struct{})
	addSignatures := func(names ...types.SignatureAlgorithmName) {
		for _, n := range names {
			signatures[n] = struct{}{}
		}
	}

	for _, bt := range backends {
		name := string(bt)

		caps, err := getCapabilities(name)
		if err != nil {
			continue
		}
		declared := caps.KeyAlgorithms

		if len(declared.ECDSACurves) > 0 {
			mergeAlgorithm(signingMap, types.AlgorithmInfo{
				Algorithm: types.AlgorithmECDSA.String(),
				Curves:    declared.ECDSACurves,
			}, name)
			addSignatures(types.SigECDSAWithSHA256, types.SigECDSAWithSHA384, types.SigECDSAWithSHA512)
		}
		if len(declared.RSAKeySizes) > 0 {
			mergeAlgorithm(signingMap, types.AlgorithmInfo{
				Algorithm: types.AlgorithmRSA.String(),
				KeySizes:  declared.RSAKeySizes,
			}, name)
			addSignatures(types.SigSHA256WithRSAPSS, types.SigSHA384WithRSAPSS, types.SigSHA512WithRSAPSS,
				types.SigSHA256WithRSA, types.SigSHA384WithRSA, types.SigSHA512WithRSA)
		}
		if declared.Ed25519 {
			mergeAlgorithm(signingMap, types.AlgorithmInfo{
				Algorithm: types.AlgorithmEd25519.String(),
			}, name)
			addSignatures(types.SigEd25519)
		}
		for _, parameterSet := range declared.MLDSA {
			mergeAlgorithm(signingMap, types.AlgorithmInfo{
				Algorithm:   string(parameterSet),
				PostQuantum: true,
			}, name)
			// A post-quantum signature is named by its key algorithm.
			addSignatures(types.SignatureAlgorithmName(parameterSet))
		}
		for _, parameterSet := range declared.MLKEM {
			mergeAlgorithm(kemMap, types.AlgorithmInfo{
				Algorithm:   string(parameterSet),
				PostQuantum: true,
			}, name)
		}
	}

	sigNames := make([]string, 0, len(signatures))
	for n := range signatures {
		sigNames = append(sigNames, string(n))
	}
	slices.Sort(sigNames)

	return &types.AlgorithmsResponse{
		Signing:          sortedAlgorithms(signingMap),
		KeyEncapsulation: sortedAlgorithms(kemMap),
		Signatures:       sigNames,
		Hashes:           buildNames(cryptoagility.KindHash),
		AEADs:            buildNames(cryptoagility.KindAEAD),
		KeyWraps:         buildNames(cryptoagility.KindKeyWrap),
		Suites:           implementedSuites(),
	}
}

// buildNames returns the sorted names of a kind the build supports: every
// name of the identifier registry, less one implemented outside the Go
// Cryptographic Module when FIPS mode is on (contract §4). go-xkms keeps
// no approved list of its own.
func buildNames(kind cryptoagility.Kind) []string {
	var out []string
	for _, id := range cryptoagility.Identifiers() {
		if id.Kind != kind || (id.OutsideFIPSModule && fips140.Enabled()) {
			continue
		}
		out = append(out, string(id.Name))
	}
	slices.Sort(out)
	return out
}

// implementedSuites returns the key-encapsulation suites go-xkms
// implements: the key release wrap's. Post-quantum and hybrid suites arrive
// with the rows that add them (contract §2).
func implementedSuites() []string {
	return []string{string(keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM)}
}

// supportedSet returns every name a discovery response lists, and the
// format values go-xkms implements, the LUKS2 header values of pkg/luks
// and the ocicrypt layer cipher (cryptoagility.FormatIdentifiers, less a
// KDF outside the Go Cryptographic Module in FIPS mode, which go-luks2
// refuses): the supported set of contract §4.
func supportedSet(resp *types.AlgorithmsResponse) cryptoagility.Set {
	set := make(cryptoagility.Set)
	add := func(names ...string) {
		for _, n := range names {
			set[cryptoagility.Name(n)] = struct{}{}
		}
	}
	for _, infos := range [][]types.AlgorithmInfo{resp.Signing, resp.KeyEncapsulation} {
		for _, info := range infos {
			add(info.Algorithm)
			add(info.Curves...)
		}
	}
	add(resp.Signatures...)
	add(resp.Hashes...)
	add(resp.AEADs...)
	add(resp.KeyWraps...)
	add(resp.Suites...)
	for _, id := range cryptoagility.FormatIdentifiers() {
		if !id.OutsideFIPSModule || !fips140.Enabled() {
			add(string(id.Name))
		}
	}
	return set
}

// allowedAlgorithms returns, per use, the supported names of resp that the
// use can run with (useSupported) and the operator and tenant policies
// allow, and the default each use would really
// select: the format's own value of a use whose default it is, when the
// policies permit it (cryptoagility.ErrFormatDefault), and for a use whose
// default is the signing key's algorithm the name chosen under signer, the
// CA key that signs certificates and transparency-log heads. With no signer
// such a use reports no default. A nil policy limits nothing.
func allowedAlgorithms(resp *types.AlgorithmsResponse, tenant string, operator, tenantPolicy *cryptoagility.Policy, signer *cryptoagility.Key) (*types.AllowedAlgorithms, error) {
	supported := supportedSet(resp)
	keys := declaredKeys(resp)
	out := &types.AllowedAlgorithms{Tenant: tenant}
	for _, use := range cryptoagility.Uses() {
		allowed, err := cryptoagility.Allowed(use, useSupported(use, supported), operator, tenantPolicy, nil)
		if err != nil {
			return nil, err
		}
		switch {
		case use.DefaultSource() != cryptoagility.DefaultFromKey:
			allowed, err = withinDeclaredKeys(use, allowed, operator, tenantPolicy, keys)
		case use == cryptoagility.UseCertificateIssuerSignature:
			allowed, err = declaredIssuerSignatures(allowed, operator, tenantPolicy, keys)
		}
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(allowed))
		for n := range allowed {
			names = append(names, string(n))
		}
		slices.Sort(names)
		au := types.AllowedUse{Use: string(use), Allowed: names}
		au.Default = useDefault(use, supported, allowed, operator, tenantPolicy, signer)
		out.Uses = append(out.Uses, au)
	}
	compatibleLUKS2Defaults(out, operator, tenantPolicy)
	return out, nil
}

// declaredKeys returns the keys the backends of resp declare they hold:
// an RSA key per declared key size, a key per declared curve, and one key
// of any other algorithm. A declaration that cannot be rated (an ECDSA
// key with no curve, an algorithm the identifier table does not rate) is
// left out.
func declaredKeys(resp *types.AlgorithmsResponse) []*cryptoagility.Key {
	var keys []*cryptoagility.Key
	add := func(k *cryptoagility.Key) {
		if _, err := k.Strength(); err == nil {
			keys = append(keys, k)
		}
	}
	for _, infos := range [][]types.AlgorithmInfo{resp.Signing, resp.KeyEncapsulation} {
		for _, info := range infos {
			alg := cryptoagility.Name(info.Algorithm)
			switch {
			case len(info.KeySizes) > 0:
				for _, bits := range info.KeySizes {
					add(&cryptoagility.Key{Algorithm: alg, Bits: bits})
				}
			case len(info.Curves) > 0:
				for _, c := range info.Curves {
					add(&cryptoagility.Key{Algorithm: alg, Curve: cryptoagility.Name(c)})
				}
			default:
				add(&cryptoagility.Key{Algorithm: alg})
			}
		}
	}
	return keys
}

// withinDeclaredKeys narrows the keyless allowed set of a use to what the
// declared keys can reach (contract §4: the supported set is what the
// backends report). A keyless call rates a name that leaves a key
// parameter open at the strongest parameter go-xkms supports (an RSA
// name at a 4096-bit modulus, ECDSA at P-521); a key algorithm, curve,
// signature, key wrap or suite name that some declared key can be used
// with is kept only when one such key admits it under the policies. A
// name no declared key can be used with, and a name of any other kind,
// keeps its keyless rating.
func withinDeclaredKeys(use cryptoagility.Use, allowed cryptoagility.Set, operator, tenantPolicy *cryptoagility.Policy, keys []*cryptoagility.Key) (cryptoagility.Set, error) {
	out := make(cryptoagility.Set)
	for name := range allowed {
		kind, err := use.KindOf(name)
		if err != nil {
			return nil, err
		}
		switch kind {
		case cryptoagility.KindKeyAlgorithm, cryptoagility.KindCurve, cryptoagility.KindSignature,
			cryptoagility.KindKeyWrap, cryptoagility.KindSuite:
		default:
			out[name] = struct{}{}
			continue
		}
		one := cryptoagility.NewSet(name)
		usable, admitted := false, false
		for _, key := range keys {
			can, err := cryptoagility.Allowed(use, one, nil, nil, key)
			if err != nil {
				return nil, err
			}
			if !can.Contains(name) {
				continue
			}
			usable = true
			ok, err := cryptoagility.Allowed(use, one, operator, tenantPolicy, key)
			if err != nil {
				return nil, err
			}
			if ok.Contains(name) {
				admitted = true
				break
			}
		}
		if !usable || admitted {
			out[name] = struct{}{}
		}
	}
	return out, nil
}

// declaredIssuerSignatures narrows the allowed certificate-issuer names to
// those the issuer signs with under a key shape a backend declares, each
// admitted by both policies under that key. pkg/ca generates and holds the
// CA key on a configured backend, so only a declared shape can be the CA
// key, and the issuer signs with the one name it selects for that shape
// (CertificateIssuerSignature: ECDSA with SHA-256 for a P-256 key).
func declaredIssuerSignatures(allowed cryptoagility.Set, operator, tenantPolicy *cryptoagility.Policy, keys []*cryptoagility.Key) (cryptoagility.Set, error) {
	use := cryptoagility.UseCertificateIssuerSignature
	out := make(cryptoagility.Set)
	for _, key := range keys {
		name := CertificateIssuerSignature(key)
		if name == "" || !allowed.Contains(name) {
			continue
		}
		ok, err := cryptoagility.Allowed(use, cryptoagility.NewSet(name), operator, tenantPolicy, key)
		if err != nil {
			return nil, err
		}
		if ok.Contains(name) {
			out[name] = struct{}{}
		}
	}
	return out, nil
}

// luks2CipherKeySizes are the volume key sizes go-luks2 formats each
// LUKS2 cipher with (cryptoagility.LUKS2Identifiers): AES-XTS with a 256-
// or 512-bit key, aes-cbc-essiv:sha256 with a 256-bit key.
var luks2CipherKeySizes = map[string][]string{
	"aes-xts-plain64":      {"256", "512"},
	"aes-cbc-essiv:sha256": {"256"},
}

// luks2PairStrength rates a LUKS2 cipher formatted with a volume key
// size: AES-XTS splits the key into two halves, so it is the weaker of the
// cipher's rating and the key size's (an XTS reading: a 512-bit key gives
// 256 bits, a 256-bit key 128); a cipher that takes a single key size is
// rated by its own entry.
func luks2PairStrength(cipher, size string) int {
	c, err := cryptoagility.Strength(cryptoagility.KindLUKS2Cipher, cryptoagility.Name(cipher))
	if err != nil || len(luks2CipherKeySizes[cipher]) < 2 {
		return c
	}
	k, err := cryptoagility.Strength(cryptoagility.KindLUKS2KeySize, cryptoagility.Name(size))
	if err != nil {
		return 0
	}
	return min(c, k)
}

// luks2CipherMinimum is the larger LUKS2 cipher minimum strength of the
// two policies, zero when neither sets one.
func luks2CipherMinimum(policies ...*cryptoagility.Policy) int {
	minimum := 0
	for _, p := range policies {
		if p == nil {
			continue
		}
		for _, up := range p.Uses {
			if up.Use == cryptoagility.UseLUKS2Cipher {
				minimum = max(minimum, up.MinStrength)
			}
		}
	}
	return minimum
}

// compatibleLUKS2Defaults resolves the LUKS2 cipher and key size defaults
// of out together, so the advertised pair can be formatted and meets the
// cipher's minimum strength as configured (luks2PairStrength): a key size
// default that does not fit the cipher default is replaced by the choice
// among the allowed key sizes that do, and with none such neither default
// is reported.
// compatibleLUKS2Defaults resolves the LUKS2 cipher and key size defaults
// of out together, from the allowed cipher and key size pairs that can be
// formatted and meet the cipher's minimum strength as configured
// (luks2PairStrength): a cipher default no allowed key size fits is
// replaced by the choice among the allowed ciphers some allowed key size
// fits, a key size default that does not fit the cipher is replaced by the
// choice among the allowed key sizes that do, and with no such pair
// neither default is reported.
func compatibleLUKS2Defaults(out *types.AllowedAlgorithms, operator, tenantPolicy *cryptoagility.Policy) {
	var cipher, size *types.AllowedUse
	for i := range out.Uses {
		switch cryptoagility.Use(out.Uses[i].Use) {
		case cryptoagility.UseLUKS2Cipher:
			cipher = &out.Uses[i]
		case cryptoagility.UseLUKS2KeySize:
			size = &out.Uses[i]
		}
	}
	if cipher == nil || size == nil || cipher.Default == "" || size.Default == "" {
		return
	}
	minimum := luks2CipherMinimum(operator, tenantPolicy)
	fits := func(c, n string) bool {
		return slices.Contains(luks2CipherKeySizes[c], n) && luks2PairStrength(c, n) >= minimum
	}
	if fits(cipher.Default, size.Default) {
		return
	}
	sizesFor := func(c string) cryptoagility.Set {
		set := make(cryptoagility.Set)
		for _, n := range size.Allowed {
			if fits(c, n) {
				set[cryptoagility.Name(n)] = struct{}{}
			}
		}
		return set
	}
	// choose is the default a use takes among the names of set, "" with
	// none (Choose, the format's own value when it defers to it).
	choose := func(use cryptoagility.Use, set cryptoagility.Set) string {
		chosen, err := cryptoagility.Choose(use, set, operator, tenantPolicy, nil)
		switch {
		case errors.Is(err, cryptoagility.ErrFormatDefault) && set.Contains(cryptoagility.Name(use.FormatDefault())):
			return use.FormatDefault()
		case err == nil:
			return string(chosen)
		}
		return ""
	}
	c := cipher.Default
	if len(sizesFor(c)) == 0 {
		ciphers := make(cryptoagility.Set)
		for _, a := range cipher.Allowed {
			if len(sizesFor(a)) > 0 {
				ciphers[cryptoagility.Name(a)] = struct{}{}
			}
		}
		c = choose(cryptoagility.UseLUKS2Cipher, ciphers)
	}
	n := size.Default
	if c != "" && !fits(c, n) {
		n = choose(cryptoagility.UseLUKS2KeySize, sizesFor(c))
	}
	if c == "" || n == "" {
		cipher.Default, size.Default = "", ""
		return
	}
	cipher.Default, size.Default = c, n
}

// useDefault is the default a call of the use would select, "" when it
// would select none: the format's own value when Choose defers to it, and
// for a key-derived use the choice under signer among the names the use's
// own signer can produce (signerCapable; no default without a signer).
func useDefault(use cryptoagility.Use, supported, allowed cryptoagility.Set, operator, tenantPolicy *cryptoagility.Policy, signer *cryptoagility.Key) string {
	var key *cryptoagility.Key
	if use.DefaultSource() == cryptoagility.DefaultFromKey {
		if signer == nil {
			return ""
		}
		keyed, err := cryptoagility.Allowed(use, signerCapable(use, supported, signer), operator, tenantPolicy, signer)
		if err != nil {
			return ""
		}
		allowed, key = keyed, signer
	}
	chosen, err := cryptoagility.Choose(use, allowed, operator, tenantPolicy, key)
	switch {
	case errors.Is(err, cryptoagility.ErrFormatDefault):
		return use.FormatDefault()
	case err != nil:
		return ""
	}
	return string(chosen)
}

// signerCapable returns the supported names of a key-derived use that the
// use's own signer can produce under key. The transparency-log head signer
// (pkg/ca/tlog) signs only with an Ed25519 key (Ed25519) or an ECDSA P-256
// key (ECDSA with SHA-256), so any other key gives that use no name. The
// certificate issuer signs with the one name pkg/ca selects for its key
// (CertificateIssuerSignature), whatever else the inventory lists.
// signerKeys are the CA key kinds pkg/ca and pkg/ca/tlog sign with, one
// per name signerCapable can give: Ed25519, ECDSA on each NIST curve, RSA.
var signerKeys = []*cryptoagility.Key{
	{Algorithm: cryptoagility.Name(types.AlgorithmEd25519)},
	{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP256)},
	{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP384)},
	{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(types.CurveP521)},
	{Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: types.RSAKeySize2048},
}

// useSupported returns the supported names the use can run with before
// any policy filters them (contract §2): for a key-derived use, the names
// its own signer can produce under some key (signerCapable), so the
// transparency-log set lists no signature its head signer cannot make;
// for any other use, supported itself.
func useSupported(use cryptoagility.Use, supported cryptoagility.Set) cryptoagility.Set {
	if use.DefaultSource() != cryptoagility.DefaultFromKey {
		return supported
	}
	out := make(cryptoagility.Set)
	for _, key := range signerKeys {
		for n := range signerCapable(use, supported, key) {
			out[n] = struct{}{}
		}
	}
	return out
}

func signerCapable(use cryptoagility.Use, supported cryptoagility.Set, key *cryptoagility.Key) cryptoagility.Set {
	var name cryptoagility.Name
	switch use {
	case cryptoagility.UseTransparencyLogSignature:
		switch {
		case key.Algorithm == cryptoagility.Name(types.AlgorithmEd25519):
			name = cryptoagility.Name(types.SigEd25519)
		case key.Algorithm == cryptoagility.Name(types.AlgorithmECDSA) && key.Curve == cryptoagility.Name(types.CurveP256):
			name = cryptoagility.Name(types.SigECDSAWithSHA256)
		}
	case cryptoagility.UseCertificateIssuerSignature:
		name = CertificateIssuerSignature(key)
	default:
		return supported
	}
	out := make(cryptoagility.Set)
	if name != "" && supported.Contains(name) {
		out[name] = struct{}{}
	}
	return out
}

// CertificateIssuerSignature returns the signature a CA key of key issues
// certificates with: the selection pkg/ca makes from the issuer's key
// type and curve (determineSignatureAlgorithm, which pkg/xkms cannot call:
// pkg/ca imports it). SHA-256 with RSA (PKCS #1 v1.5) for an RSA key,
// ECDSA with SHA-384 on P-384, with SHA-512 on P-521 and with SHA-256 on
// any other curve, Ed25519 for an Ed25519 key, and "" for any other key.
// pkg/ca pins its issued certificates to it.
func CertificateIssuerSignature(key *cryptoagility.Key) cryptoagility.Name {
	if key == nil {
		return ""
	}
	switch key.Algorithm {
	case cryptoagility.Name(types.AlgorithmRSA):
		return cryptoagility.Name(types.SigSHA256WithRSA)
	case cryptoagility.Name(types.AlgorithmECDSA):
		switch key.Curve {
		case cryptoagility.Name(types.CurveP384):
			return cryptoagility.Name(types.SigECDSAWithSHA384)
		case cryptoagility.Name(types.CurveP521):
			return cryptoagility.Name(types.SigECDSAWithSHA512)
		}
		return cryptoagility.Name(types.SigECDSAWithSHA256)
	case cryptoagility.Name(types.AlgorithmEd25519):
		return cryptoagility.Name(types.SigEd25519)
	}
	return ""
}

// mergeAlgorithm adds the backend name, curves and key sizes to an existing
// entry in the map, or creates a new entry if one does not yet exist.
func mergeAlgorithm(m map[string]*types.AlgorithmInfo, info types.AlgorithmInfo, backend string) {
	existing, ok := m[info.Algorithm]
	if !ok {
		info.Curves = slices.Sorted(slices.Values(info.Curves))
		info.KeySizes = slices.Sorted(slices.Values(info.KeySizes))
		info.Backends = []string{backend}
		m[info.Algorithm] = &info
		return
	}
	existing.Curves = sortedUnion(existing.Curves, info.Curves)
	existing.KeySizes = sortedUnion(existing.KeySizes, info.KeySizes)
	existing.Backends = append(existing.Backends, backend)
}

// sortedUnion returns the sorted union of a and b, each value once.
func sortedUnion[T cmp.Ordered](a, b []T) []T {
	return slices.Compact(slices.Sorted(slices.Values(slices.Concat(a, b))))
}

// sortedAlgorithms converts the map values to a sorted slice for
// deterministic JSON output.
func sortedAlgorithms(m map[string]*types.AlgorithmInfo) []types.AlgorithmInfo {
	result := make([]types.AlgorithmInfo, 0, len(m))
	for _, info := range m {
		result = append(result, *info)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Algorithm < result[j].Algorithm
	})
	return result
}

// DiscoverAlgorithms is a convenience wrapper that uses the compiled-in
// backend registry and the global GetBackendCapabilities function.
func DiscoverAlgorithms() *types.AlgorithmsResponse {
	return BuildAlgorithmsResponse(SupportedBackends(), GetBackendCapabilities)
}
