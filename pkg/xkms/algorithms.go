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
	"crypto/x509"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"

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
// Capabilities.KeyAlgorithms declares. GetSupportedAlgorithms reads the same
// declaration but lists no ML-DSA or ML-KEM set, so a backend's post-quantum
// keys appear only here. The function deduplicates algorithms by name: when
// multiple backends support the same algorithm, their identifiers, curves and
// key sizes are merged into a single AlgorithmInfo entry.
//
// The signatures are those the declared keys can sign with on their backend,
// by the templates key creation is judged under (declaredSignatureNames): a
// GCP KMS key signs with one scheme and never PSS. A backend is taken to be
// of the type its name says.
func BuildAlgorithmsResponse(
	backends []BackendType,
	getCapabilities CapabilitiesProvider,
) *types.AlgorithmsResponse {
	return buildAlgorithms(backends, getCapabilities, func(name string) types.BackendType {
		return types.BackendType(name)
	})
}

// buildAlgorithms is BuildAlgorithmsResponse with the key provider type of
// each backend given by name: a service registers a backend under any name.
func buildAlgorithms(
	backends []BackendType,
	getCapabilities CapabilitiesProvider,
	providerType func(name string) types.BackendType,
) *types.AlgorithmsResponse {
	resp, _ := buildInventory(backends, getCapabilities, providerType)
	return resp
}

// declaredInventory is what a discovery response does not carry of the
// backends it lists: which backend's key makes which signature, and which
// curves a backend agrees keys on.
type declaredInventory struct {
	// keys are the keys the backends declare. An RSA or ECDSA key carries
	// the names it can be used with, which leave out the signatures its own
	// backend cannot make under it.
	keys []*cryptoagility.Key
	// agreementCurves are the curves of the backends that agree ECDH keys;
	// a curve a backend only signs on is not among them.
	agreementCurves cryptoagility.Set
}

// buildInventory is buildAlgorithms, and returns the inventory of the same
// backends too.
func buildInventory(
	backends []BackendType,
	getCapabilities CapabilitiesProvider,
	providerType func(name string) types.BackendType,
) (*types.AlgorithmsResponse, declaredInventory) {

	// signingMap and kemMap accumulate per-algorithm backend lists.
	signingMap := make(map[string]*types.AlgorithmInfo)
	kemMap := make(map[string]*types.AlgorithmInfo)
	signatures := make(map[types.SignatureAlgorithmName]struct{})
	addSignatures := func(names ...types.SignatureAlgorithmName) {
		for _, n := range names {
			signatures[n] = struct{}{}
		}
	}
	inventory := declaredInventory{agreementCurves: make(cryptoagility.Set)}
	// addKey records a declared key. A key that cannot be rated is left out.
	addKey := func(key *cryptoagility.Key) {
		if _, err := key.Strength(); err == nil {
			inventory.keys = append(inventory.keys, key)
		}
	}
	addKeySignatures := func(backend string, attrs *types.KeyAttributes, key *cryptoagility.Key) {
		names := declaredSignatureNames(providerType(backend), attrs)
		for _, n := range names {
			addSignatures(types.SignatureAlgorithmName(n))
		}
		makes := cryptoagility.NewSet(names...)
		key.Names = withoutNames(func(id cryptoagility.Identifier) bool {
			return id.Kind == cryptoagility.KindSignature && !makes.Contains(id.Name)
		})
		addKey(key)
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
			for _, c := range declared.ECDSACurves {
				curve, err := types.ParseCurve(c)
				if err != nil {
					continue
				}
				addKeySignatures(name, &types.KeyAttributes{
					KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.ECDSA,
					ECCAttributes: &types.ECCAttributes{Curve: curve},
				}, &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmECDSA), Curve: cryptoagility.Name(c)})
				if caps.KeyAgreement {
					inventory.agreementCurves[cryptoagility.Name(c)] = struct{}{}
				}
			}
		}
		if len(declared.RSAKeySizes) > 0 {
			mergeAlgorithm(signingMap, types.AlgorithmInfo{
				Algorithm: types.AlgorithmRSA.String(),
				KeySizes:  declared.RSAKeySizes,
			}, name)
			for _, bits := range declared.RSAKeySizes {
				addKeySignatures(name, &types.KeyAttributes{
					KeyType: types.KeyTypeSigning, KeyAlgorithm: x509.RSA,
					RSAAttributes: &types.RSAAttributes{KeySize: bits},
				}, &cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: bits})
			}
		}
		if declared.Ed25519 {
			mergeAlgorithm(signingMap, types.AlgorithmInfo{
				Algorithm: types.AlgorithmEd25519.String(),
			}, name)
			addSignatures(types.SigEd25519)
			addKey(&cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmEd25519)})
		}
		for _, parameterSet := range declared.MLDSA {
			mergeAlgorithm(signingMap, types.AlgorithmInfo{
				Algorithm:   string(parameterSet),
				PostQuantum: true,
			}, name)
			// A post-quantum signature is named by its key algorithm.
			addSignatures(types.SignatureAlgorithmName(parameterSet))
			addKey(&cryptoagility.Key{Algorithm: cryptoagility.Name(parameterSet)})
		}
		for _, parameterSet := range declared.MLKEM {
			mergeAlgorithm(kemMap, types.AlgorithmInfo{
				Algorithm:   string(parameterSet),
				PostQuantum: true,
			}, name)
			addKey(&cryptoagility.Key{Algorithm: cryptoagility.Name(parameterSet)})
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
		LUKS2Ciphers:     formatNames(cryptoagility.KindLUKS2Cipher),
		LUKS2KeySizes:    formatNames(cryptoagility.KindLUKS2KeySize),
		LUKS2KDFs:        formatNames(cryptoagility.KindLUKS2KDF),
		LUKS2Integrity:   formatNames(cryptoagility.KindLUKS2Integrity),
		OCICryptCiphers:  implementedOCICryptCiphers(),
	}, inventory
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

// formatNames lists the format values of one kind the build supports
// (cryptoagility.FormatIdentifiers), sorted, without one implemented
// outside the Go Cryptographic Module in FIPS mode.
func formatNames(kind cryptoagility.Kind) []string {
	var out []string
	for _, id := range cryptoagility.FormatIdentifiers() {
		if id.Kind != kind || (id.OutsideFIPSModule && fips140.Enabled()) {
			continue
		}
		out = append(out, string(id.Name))
	}
	slices.Sort(out)
	return out
}

// implementedOCICryptCiphers lists the ocicrypt layer ciphers go-xkms can
// encrypt an image layer with: none, as the build has no image-layer
// encryption path. The identifier table keeps the ocicrypt cipher names
// (cryptoagility.FormatIdentifiers) so a policy naming one still parses,
// but discovery publishes none as supported, nor a default for the
// image-layer use, until an implementation provides it (docs/SPEC.md
// crypto-agility row).
func implementedOCICryptCiphers() []string {
	return nil
}

// implementedChannelGroups is the supported set of the channel key-exchange
// use: empty, as no server or client chooses its TLS group by that use yet,
// so discovery reports neither a group nor a default for it. The use has a
// set of its own because a group shares its name with a curve (P-256): the
// curves of a discovery response are the ones backends hold keys on, not
// the groups of a channel.
func implementedChannelGroups() cryptoagility.Set {
	return cryptoagility.NewSet()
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
	add(resp.LUKS2Ciphers...)
	add(resp.LUKS2KeySizes...)
	add(resp.LUKS2KDFs...)
	add(resp.LUKS2Integrity...)
	add(resp.OCICryptCiphers...)
	return set
}

// supportedExchanges is the supported set of the IPsec key exchange: the
// curves a backend agrees keys on, the ML-KEM parameter sets of resp, and
// the hybrid pair when both its halves are among them. A curve a backend
// only signs on (P-384 for ECDSA) is no key exchange.
func supportedExchanges(resp *types.AlgorithmsResponse, agreementCurves cryptoagility.Set) cryptoagility.Set {
	set := maps.Clone(agreementCurves)
	if set == nil {
		set = make(cryptoagility.Set)
	}
	for _, info := range resp.KeyEncapsulation {
		set[cryptoagility.Name(info.Algorithm)] = struct{}{}
	}
	for _, pair := range cryptoagility.UseIPsecKeyExchange.Defaults() {
		classical, postQuantum, _ := strings.Cut(string(pair), "+")
		if set.Contains(cryptoagility.Name(classical)) && set.Contains(cryptoagility.Name(postQuantum)) {
			set[pair] = struct{}{}
		}
	}
	return set
}

// devicePolicySignatures is the supported set of the device-policy
// statement: Ed25519, the one signature SetDeviceSharePolicy makes and
// devicereg.VerifyPolicy accepts, when supported holds it.
func devicePolicySignatures(supported cryptoagility.Set) cryptoagility.Set {
	const signer = cryptoagility.Name(types.SigEd25519)
	if !supported.Contains(signer) {
		return cryptoagility.NewSet()
	}
	return cryptoagility.NewSet(signer)
}

// allowedAlgorithmsUnder returns, per use, the supported names of resp that the
// operator and tenant policies allow under a key of inventory
// (withinDeclaredKeys; for a key-derived use, the names its own
// signer makes under such a key: declaredSignerSignatures), and the
// default each use would really
// select: the format's own value of a use whose default it is, when the
// policies permit it (cryptoagility.ErrFormatDefault), and for a use whose
// default is the signing key's algorithm the name chosen under that key:
// issuer, the key of the CA that signs the tenant's certificates, for the
// certificate-issuer use, and logSigner, the key that signs
// transparency-log heads, for the log use. With no such key the use
// reports no default. A nil policy limits nothing.
// inventory holds what the backends of resp declare and resp does not carry
// (buildInventory), with their symmetric keys (declaredSymmetricKeys).
func allowedAlgorithmsUnder(resp *types.AlgorithmsResponse, inventory declaredInventory, tenant string, operator, tenantPolicy *cryptoagility.Policy, issuer, logSigner *cryptoagility.Key) (*types.AllowedAlgorithms, error) {
	supported := supportedSet(resp)
	out := &types.AllowedAlgorithms{Tenant: tenant}
	for _, use := range cryptoagility.Uses() {
		useSupported := supported
		switch use {
		case cryptoagility.UseChannelKeyExchange:
			useSupported = implementedChannelGroups()
		case cryptoagility.UseIPsecKeyExchange:
			useSupported = supportedExchanges(resp, inventory.agreementCurves)
		case cryptoagility.UseDevicePolicyStatement:
			useSupported = devicePolicySignatures(supported)
		}
		allowed, err := cryptoagility.Allowed(use, useSupported, operator, tenantPolicy, nil)
		if err != nil {
			return nil, err
		}
		switch {
		case use.DefaultSource() != cryptoagility.DefaultFromKey:
			allowed, err = withinDeclaredKeys(use, allowed, operator, tenantPolicy, inventory.keys)
		default:
			allowed, err = declaredSignerSignatures(use, allowed, operator, tenantPolicy, inventory.keys)
		}
		if err == nil && use == cryptoagility.UseCertificateIssuerSignature && issuer != nil {
			// The issuer may be a tenant CA in a KMS outside the
			// backends of resp: the signatures its own key makes, as
			// both policies allow them, are this use's too.
			allowed, err = withIssuerSignatures(allowed, operator, tenantPolicy, issuer)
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
		signer := logSigner
		if use == cryptoagility.UseCertificateIssuerSignature {
			signer = issuer
		}
		au.Default = useDefault(use, allowed, operator, tenantPolicy, signer)
		out.Uses = append(out.Uses, au)
	}
	compatibleLUKS2Defaults(out, operator, tenantPolicy)
	compatibleCertificateDefaults(out, operator, tenantPolicy)
	return out, nil
}

// withinDeclaredKeys narrows the keyless allowed set of a use to what the
// declared keys can reach (contract §4: the supported set is what the
// backends report). A keyless call rates a name that leaves a key
// parameter open at the strongest parameter go-xkms supports (an RSA
// name at a 4096-bit modulus, ECDSA at P-521); a key algorithm, curve,
// signature, key wrap or suite name that some declared key can be used
// with is kept only when one such key admits it under the policies. A
// service-account token signature or key-service wrap no declared key can
// be used with is dropped (declaredKeyOnly); any other name no
// declared key can be used with, and a name of any other kind, keeps its
// keyless rating.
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
		// A service-account token is signed by a declared key, and a
		// key-service wrap wraps one service key under another, and an image
		// layer key is wrapped under a held tenant image key: a token
		// signature, service wrap or image wrap none of them can make is
		// never offered.
		if admitted || (!usable && !declaredKeyOnly(use, kind)) {
			out[name] = struct{}{}
		}
	}
	return out, nil
}

// declaredKeyOnly reports whether a name of the kind runs for the use only
// under a key a backend declares, so discovery drops it when no declared
// key can be used with it: a service-account token signature (the token
// signer signs with a service key), a key-service wrap (both keys are
// the key service's) and an image layer key wrap or suite (the layer key
// is wrapped under a named tenant image key go-xkms holds, image-key-wrap).
func declaredKeyOnly(use cryptoagility.Use, kind cryptoagility.Kind) bool {
	switch {
	case use == cryptoagility.UseServiceAccountToken && kind == cryptoagility.KindSignature:
		return true
	case use == cryptoagility.UseKeyServiceWrap && kind == cryptoagility.KindKeyWrap:
		return true
	case use == cryptoagility.UseImageLayerKeyWrap && (kind == cryptoagility.KindKeyWrap || kind == cryptoagility.KindSuite):
		return true
	}
	return false
}

// declaredSignerSignatures narrows the allowed names of a key-derived use
// (the certificate issuer's, the transparency-log head's) to those the
// use's own signer makes under a key shape a backend declares, each
// admitted by both policies under that key (cryptoagility.Allowed applies
// the signer's capabilities). pkg/ca generates and holds the CA key, which
// signs certificates and log heads, on a configured backend, so only a
// declared shape can be that key: a backend declaring only P-384 ECDSA
// gives the log, which signs with Ed25519 or ECDSA P-256, no name.
func declaredSignerSignatures(use cryptoagility.Use, allowed cryptoagility.Set, operator, tenantPolicy *cryptoagility.Policy, keys []*cryptoagility.Key) (cryptoagility.Set, error) {
	out := make(cryptoagility.Set)
	for _, key := range keys {
		ok, err := cryptoagility.Allowed(use, allowed, operator, tenantPolicy, key)
		if err != nil {
			return nil, err
		}
		for n := range ok {
			out[n] = struct{}{}
		}
	}
	return out, nil
}

// withIssuerSignatures adds to allowed the issuer signatures
// (issuerSignatures) that issuer, the key of the CA that signs the
// tenant's certificates, makes and the operator and tenant policies allow
// under it: the CA signs with its own key, wherever that key is held, so
// a backend inventory without its key shape removes none of them.
func withIssuerSignatures(allowed cryptoagility.Set, operator, tenantPolicy *cryptoagility.Policy, issuer *cryptoagility.Key) (cryptoagility.Set, error) {
	own, err := cryptoagility.Allowed(cryptoagility.UseCertificateIssuerSignature, issuerSignatures, operator, tenantPolicy, issuer)
	if err != nil {
		return nil, err
	}
	out := make(cryptoagility.Set, len(allowed)+len(own))
	for n := range allowed {
		out[n] = struct{}{}
	}
	for n := range own {
		out[n] = struct{}{}
	}
	return out, nil
}

// luks2CipherKeySizes are the volume key sizes go-luks2 formats each
// LUKS2 cipher with (cryptoagility.LUKS2Identifiers): AES-XTS with a 256-
// or 512-bit key, aes-cbc-essiv:sha256 and aes-gcm-random with a 256-bit
// key.
var luks2CipherKeySizes = map[string][]string{
	"aes-xts-plain64":      {"256", "512"},
	"aes-cbc-essiv:sha256": {"256"},
	"aes-gcm-random":       {"256"},
}

// luks2CipherIntegrity are the integrity modes go-luks2 formats each LUKS2
// cipher with: AES-XTS with none or an HMAC, aes-cbc-essiv:sha256 with none
// and aes-gcm-random only with "aead".
var luks2CipherIntegrity = map[string][]string{
	"aes-xts-plain64":      {"none", "hmac(sha256)", "hmac(sha512)"},
	"aes-cbc-essiv:sha256": {"none"},
	"aes-gcm-random":       {"aead"},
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

// compatibleLUKS2Defaults resolves the LUKS2 cipher, key size and integrity
// mode of out together. A cipher counts only with a mode go-luks2 formats it
// with (luks2CipherIntegrity), and the cipher default goes with the
// integrity default. That one is "none" or not reported: pkg/luks gives a
// volume a mode only when the caller names it, so where the policies refuse
// "none" no default is reported. The cipher and key size defaults come
// from the allowed cipher and key size pairs that can be
// formatted and meet the cipher's minimum strength as configured
// (luks2PairStrength): a cipher default no allowed key size fits is
// replaced by the choice among the allowed ciphers some allowed key size
// fits, a key size default that does not fit the cipher is replaced by the
// choice among the allowed key sizes that do, and with no such pair (none
// when either parameter has no permitted value) neither default is
// reported. The lists keep only the values of some such choice, so a caller
// choosing from the advertised lists can format a volume.
func compatibleLUKS2Defaults(out *types.AllowedAlgorithms, operator, tenantPolicy *cryptoagility.Policy) {
	var cipher, size, integrity *types.AllowedUse
	for i := range out.Uses {
		switch cryptoagility.Use(out.Uses[i].Use) {
		case cryptoagility.UseLUKS2Cipher:
			cipher = &out.Uses[i]
		case cryptoagility.UseLUKS2KeySize:
			size = &out.Uses[i]
		case cryptoagility.UseLUKS2Integrity:
			integrity = &out.Uses[i]
		}
	}
	if cipher == nil || size == nil || integrity == nil {
		return
	}
	minimum := luks2CipherMinimum(operator, tenantPolicy)
	fits := func(c, n string) bool {
		return slices.Contains(luks2CipherKeySizes[c], n) && luks2PairStrength(c, n) >= minimum
	}
	goesWith := func(c, mode string) bool { return slices.Contains(luks2CipherIntegrity[c], mode) }
	// Only a value of some compatible choice is one a caller can format a
	// volume with: the lists keep only those.
	pairedCiphers := []string{}
	for _, c := range cipher.Allowed {
		if slices.ContainsFunc(size.Allowed, func(n string) bool { return fits(c, n) }) &&
			slices.ContainsFunc(integrity.Allowed, func(m string) bool { return goesWith(c, m) }) {
			pairedCiphers = append(pairedCiphers, c)
		}
	}
	pairedSizes := []string{}
	for _, n := range size.Allowed {
		if slices.ContainsFunc(pairedCiphers, func(c string) bool { return fits(c, n) }) {
			pairedSizes = append(pairedSizes, n)
		}
	}
	pairedModes := []string{}
	for _, m := range integrity.Allowed {
		if slices.ContainsFunc(pairedCiphers, func(c string) bool { return goesWith(c, m) }) {
			pairedModes = append(pairedModes, m)
		}
	}
	cipher.Allowed, size.Allowed, integrity.Allowed = pairedCiphers, pairedSizes, pairedModes
	integrity.Default = ""
	if mode := cryptoagility.UseLUKS2Integrity.FormatDefault(); slices.Contains(pairedModes, mode) {
		integrity.Default = mode
	}
	if cipher.Default == "" || size.Default == "" || integrity.Default == "" {
		// One parameter has no permitted value, or no pair can be
		// formatted: the other's default cannot format a volume on its own.
		cipher.Default, size.Default = "", ""
		return
	}
	// ciphers are those that go with the integrity default.
	ciphers := make(cryptoagility.Set)
	for _, c := range pairedCiphers {
		if goesWith(c, integrity.Default) {
			ciphers[cryptoagility.Name(c)] = struct{}{}
		}
	}
	if ciphers.Contains(cryptoagility.Name(cipher.Default)) && fits(cipher.Default, size.Default) {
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
	if !ciphers.Contains(cryptoagility.Name(c)) {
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

// compatibleCertificateDefaults resolves the unit certificate key and
// curve defaults of out together, so the advertised pair is a key both
// uses admit under both policies (cryptoagility.Allowed under that key): a
// key algorithm on a curve (ECDSA, Ed25519 on its own) is rated on it, so
// with P-256 and P-384 declared and a 192-bit minimum on the key, ECDSA
// is allowed on P-384 alone. A curve default the key default cannot be on
// is replaced by the choice among the allowed curves it can; a key default
// no allowed curve fits by the choice among the allowed key algorithms
// that take no curve or have one that fits; with no such pair neither
// default is reported. A key default that takes no curve (RSA), as given
// or as chosen, reports no curve default, so RSA is never paired with an
// ECDSA curve, and with no key default no curve default is reported. Only
// a key the certificate profile certifies (certificateSubjectKeys) is a
// key default: an ML-KEM key cannot sign its CSR, so it is never chosen,
// and with no such key neither default is reported.
// certificateSubjectKeys are the subject key algorithms the unit
// certificate profile certifies (pkg/ca NewX509SVIDProfile: ECDSA, RSA and
// Ed25519); every one of them signs the CSR that requests it.
var certificateSubjectKeys = map[string]bool{
	string(types.AlgorithmECDSA):   true,
	string(types.AlgorithmRSA):     true,
	string(types.AlgorithmEd25519): true,
}

func compatibleCertificateDefaults(out *types.AllowedAlgorithms, operator, tenantPolicy *cryptoagility.Policy) {
	var keyUse, curveUse *types.AllowedUse
	for i := range out.Uses {
		switch cryptoagility.Use(out.Uses[i].Use) {
		case cryptoagility.UseUnitCertificateKey:
			keyUse = &out.Uses[i]
		case cryptoagility.UseUnitCertificateCurve:
			curveUse = &out.Uses[i]
		}
	}
	if keyUse == nil || curveUse == nil {
		return
	}
	onCurve := func(alg string) bool {
		return alg == string(types.AlgorithmECDSA) || alg == string(types.AlgorithmEd25519)
	}
	admitted := func(use cryptoagility.Use, name string, key *cryptoagility.Key) bool {
		set, err := cryptoagility.Allowed(use, cryptoagility.NewSet(cryptoagility.Name(name)), operator, tenantPolicy, key)
		return err == nil && set.Contains(cryptoagility.Name(name))
	}
	fits := func(alg, curve string) bool {
		key := &cryptoagility.Key{Algorithm: cryptoagility.Name(alg)}
		if alg == string(types.AlgorithmECDSA) {
			key.Curve = cryptoagility.Name(curve)
		}
		return admitted(cryptoagility.UseUnitCertificateKey, alg, key) &&
			admitted(cryptoagility.UseUnitCertificateCurve, curve, key)
	}
	curvesFor := func(alg string) cryptoagility.Set {
		set := make(cryptoagility.Set)
		for _, c := range curveUse.Allowed {
			if fits(alg, c) {
				set[cryptoagility.Name(c)] = struct{}{}
			}
		}
		return set
	}
	choose := func(use cryptoagility.Use, set cryptoagility.Set) string {
		chosen, err := cryptoagility.Choose(use, set, operator, tenantPolicy, nil)
		if err != nil {
			return ""
		}
		return string(chosen)
	}
	// The profile's limits bound what is published, not only the default:
	// a key the CSR cannot carry, or an on-curve key with no admitted
	// curve, leaves the key list, and a curve no remaining key fits leaves
	// the curve list.
	keys := make([]string, 0, len(keyUse.Allowed))
	for _, a := range keyUse.Allowed {
		if certificateSubjectKeys[a] && (!onCurve(a) || len(curvesFor(a)) > 0) {
			keys = append(keys, a)
		}
	}
	curves := make([]string, 0, len(curveUse.Allowed))
	for _, c := range curveUse.Allowed {
		for _, a := range keys {
			if onCurve(a) && fits(a, c) {
				curves = append(curves, c)
				break
			}
		}
	}
	keyUse.Allowed, curveUse.Allowed = keys, curves
	alg, curve := keyUse.Default, curveUse.Default
	if alg == "" {
		curveUse.Default = ""
		return
	}
	subject := certificateSubjectKeys[alg]
	if subject && !onCurve(alg) {
		curveUse.Default = ""
		return
	}
	if subject && curve != "" && fits(alg, curve) {
		return
	}
	if !subject || len(curvesFor(alg)) == 0 {
		algs := make(cryptoagility.Set)
		for _, a := range keyUse.Allowed {
			if certificateSubjectKeys[a] && (!onCurve(a) || len(curvesFor(a)) > 0) {
				algs[cryptoagility.Name(a)] = struct{}{}
			}
		}
		alg = choose(cryptoagility.UseUnitCertificateKey, algs)
	}
	switch {
	case !onCurve(alg):
		curve = ""
	case !fits(alg, curve):
		curve = choose(cryptoagility.UseUnitCertificateCurve, curvesFor(alg))
	}
	if alg == "" || (onCurve(alg) && curve == "") {
		keyUse.Default, curveUse.Default = "", ""
		return
	}
	keyUse.Default, curveUse.Default = alg, curve
}

// useDefault is the default a call of the use would select among allowed,
// the use's advertised allowed set, "" when it would select none: the
// format's own value when Choose defers to it, and for a key-derived use
// the choice under signer among the allowed names the use's own signer
// can produce (cryptoagility.Allowed; no default without a signer), so a default
// is never outside the Allowed list of the same response.
func useDefault(use cryptoagility.Use, allowed cryptoagility.Set, operator, tenantPolicy *cryptoagility.Policy, signer *cryptoagility.Key) string {
	var key *cryptoagility.Key
	if use.DefaultSource() == cryptoagility.DefaultFromKey {
		if signer == nil {
			return ""
		}
		keyed, err := cryptoagility.Allowed(use, allowed, operator, tenantPolicy, signer)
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
