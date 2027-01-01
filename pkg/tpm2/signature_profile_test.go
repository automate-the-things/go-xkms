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

package tpm2

import (
	"cmp"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"maps"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// profileTestKey is the RSA key every profileDevice signs with.
var profileTestKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

// profileAlgorithmAttributes are the attributes a TPM reports for the hashes of
// a profileDevice, and for algorithms that are built on a hash.
var profileAlgorithmAttributes = map[tpm2.TPMAlgID]tpm2.TPMAAlgorithm{
	tpm2.TPMAlgSHA256: {Hash: true},
	tpm2.TPMAlgSHA384: {Hash: true},
	tpm2.TPMAlgSHA512: {Hash: true},
	tpm2.TPMAlgSM3256: {Hash: true},
	tpm2.TPMAlgHMAC:   {Hash: true, Signing: true},
	tpm2.TPMAlgMGF1:   {Hash: true, Method: true},
}

const profileTestKeyHandle = tpm2.TPMHandle(0x80000001)

// profileDevice is a transport that answers as a TPM with a chosen set of
// algorithms, curves and RSA sizes, and that makes RSA-PSS signatures with a
// chosen salt length. It stands for the devices the simulator cannot be made
// to be.
type profileDevice struct {
	algorithms []tpm2.TPMAlgID
	curves     []tpm2.TPMECCCurve
	rsaKeyBits []int
	saltLen    int // 0: as long as the digest; a longer one is cut to what fits

	// verdict, when set, answers TPM2_TestParms for a signature scheme with a
	// hash and an RSA size or a curve.
	verdict func(scheme, hash tpm2.TPMAlgID, param uint16) tpm2.TPMRC
	// signVerdict, when set, answers TPM2_Sign for a hash.
	signVerdict func(hash tpm2.TPMAlgID) tpm2.TPMRC
	// fail answers a command with the response code instead of running it.
	fail map[tpm2.TPMCC]tpm2.TPMRC
	// garbage makes the signature one that verifies under no salt length.
	garbage bool

	sent   []tpm2.TPMCC
	loaded []tpm2.TPMHandle
	// testKeyBits and testHash are those of the last test signature.
	testKeyBits int
	testHash    crypto.Hash
	// signed has the key size of the last test signature made with a hash.
	signed map[crypto.Hash]int
	// saltLens, when it has the hash, overrides saltLen.
	saltLens map[crypto.Hash]int
}

func (d *profileDevice) Send(cmd []byte) ([]byte, error) {
	cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
	d.sent = append(d.sent, cc)
	if rc, ok := d.fail[cc]; ok {
		return profileResponse(rc, nil), nil
	}
	switch cc {
	case tpm2.TPMCCGetCapability:
		return d.getCapability(tpm2.TPMCap(binary.BigEndian.Uint32(cmd[10:14])))
	case tpm2.TPMCCTestParms:
		return profileResponse(d.testParms(cmd[10:]), nil), nil
	case tpm2.TPMCCCreatePrimary:
		return d.createPrimary(cmd)
	case tpm2.TPMCCSign:
		return d.sign(cmd)
	case tpm2.TPMCCFlushContext:
		handle := tpm2.TPMHandle(binary.BigEndian.Uint32(cmd[10:14]))
		d.loaded = slices.DeleteFunc(d.loaded, func(h tpm2.TPMHandle) bool { return h == handle })
		return profileResponse(tpm2.TPMRCSuccess, nil), nil
	}
	return profileResponse(tpm2.TPMRCCommandCode, nil), nil
}

const (
	profileRCValue  = tpm2.TPMRC(0x1c4) // TPM_RC_VALUE, parameter 1
	profileRCSize   = tpm2.TPMRC(0x1d5) // TPM_RC_SIZE, parameter 1
	profileRCScheme = tpm2.TPMRC(0x2d2) // TPM_RC_SCHEME, parameter 2
	profileRCHash   = tpm2.TPMRC(0x2c3) // TPM_RC_HASH, parameter 2
)

// testParms answers for a TPMT_PUBLIC_PARMS: type, symmetric, scheme, the hash
// of a scheme that is not null, then keyBits or curve.
func (d *profileDevice) testParms(parms []byte) tpm2.TPMRC {
	field := func(i int) uint16 { return binary.BigEndian.Uint16(parms[2*i:]) }
	scheme, hash, param := tpm2.TPMAlgID(field(2)), tpm2.TPMAlgNull, field(3)
	if scheme != tpm2.TPMAlgNull {
		hash, param = tpm2.TPMAlgID(field(3)), field(4)
	}
	if tpm2.TPMAlgID(field(0)) == tpm2.TPMAlgRSA && !slices.Contains(d.rsaKeyBits, int(param)) {
		return profileRCValue
	}
	if scheme != tpm2.TPMAlgNull && d.verdict != nil {
		return d.verdict(scheme, hash, param)
	}
	return tpm2.TPMRCSuccess
}

func (d *profileDevice) getCapability(capability tpm2.TPMCap) ([]byte, error) {
	data := tpm2.TPMSCapabilityData{Capability: capability}
	switch capability {
	case tpm2.TPMCapAlgs:
		list := &tpm2.TPMLAlgProperty{}
		for _, alg := range d.algorithms {
			list.AlgProperties = append(list.AlgProperties, tpm2.TPMSAlgProperty{
				Alg: alg, AlgProperties: profileAlgorithmAttributes[alg]})
		}
		data.Data = tpm2.NewTPMUCapabilities(capability, list)
	case tpm2.TPMCapECCCurves:
		if !slices.Contains(d.algorithms, tpm2.TPMAlgECC) {
			return profileResponse(tpm2.TPMRC(0x1c4), nil), nil
		}
		data.Data = tpm2.NewTPMUCapabilities(capability, &tpm2.TPMLECCCurve{ECCCurves: d.curves})
	case tpm2.TPMCapHandles:
		data.Data = tpm2.NewTPMUCapabilities(capability, &tpm2.TPMLHandle{Handle: d.loaded})
	case tpm2.TPMCapTPMProperties:
		data.Data = tpm2.NewTPMUCapabilities(capability, &tpm2.TPMLTaggedTPMProperty{})
	}
	return profileResponse(tpm2.TPMRCSuccess, append([]byte{0}, tpm2.Marshal(data)...)), nil
}

func (d *profileDevice) createPrimary(cmd []byte) ([]byte, error) {
	// header, parent handle, authorization area, TPM2B_SENSITIVE_CREATE, then
	// the TPM2B_PUBLIC with keyBits 14 bytes into the public area.
	public := cmd[18+binary.BigEndian.Uint32(cmd[14:18]):]
	public = public[2+binary.BigEndian.Uint16(public)+2:]
	d.testKeyBits = int(binary.BigEndian.Uint16(public[14:]))
	key, err := profileTestKey()
	if err != nil {
		return nil, err
	}
	d.loaded = append(d.loaded, profileTestKeyHandle)
	rsp, err := tpm2.MarshalResponse(tpm2.CreatePrimary{}, &tpm2.CreatePrimaryResponse{
		OutPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgRSA,
			NameAlg: tpm2.TPMAlgSHA256,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme:    tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull},
				KeyBits:   2048,
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()}),
		}),
		CreationTicket: tpm2.TPMTTKCreation{Tag: tpm2.TPMSTCreation, Hierarchy: tpm2.TPMRHNull},
		Name:           tpm2.TPM2BName{Buffer: []byte("name")},
	})
	if err != nil {
		return nil, err
	}
	return profileSessionResponse(binary.BigEndian.AppendUint32(nil, uint32(profileTestKeyHandle)), rsp[8:]), nil
}

// sign makes an RSA-PSS signature with the hash the command names. As a TPM
// does, it refuses another scheme, a hash it does not have and a digest that is
// not as long as that hash.
func (d *profileDevice) sign(cmd []byte) ([]byte, error) {
	// header, key handle, authorization area, the TPM2B_DIGEST, then the
	// TPMT_SIG_SCHEME: a scheme and its hash.
	params := cmd[18+binary.BigEndian.Uint32(cmd[14:18]):]
	digest := params[2 : 2+binary.BigEndian.Uint16(params)]
	inScheme := params[2+len(digest):]
	if tpm2.TPMAlgID(binary.BigEndian.Uint16(inScheme)) != tpm2.TPMAlgRSAPSS {
		return profileResponse(profileRCScheme, nil), nil
	}
	hashAlg := tpm2.TPMAlgID(binary.BigEndian.Uint16(inScheme[2:]))
	hash, err := hashAlg.Hash()
	if err != nil || !slices.Contains(d.algorithms, hashAlg) {
		return profileResponse(profileRCHash, nil), nil
	}
	if len(digest) != hash.Size() {
		return profileResponse(profileRCSize, nil), nil
	}
	d.testHash = hash
	if d.signVerdict != nil {
		if rc := d.signVerdict(hashAlg); rc != tpm2.TPMRCSuccess {
			return profileResponse(rc, nil), nil
		}
	}
	key, err := profileTestKey()
	if err != nil {
		return nil, err
	}
	if d.signed == nil {
		d.signed = make(map[crypto.Hash]int)
	}
	d.signed[hash] = d.testKeyBits
	saltLen := min(cmp.Or(d.saltLens[hash], d.saltLen, len(digest)), key.Size()-hash.Size()-2)
	signature := signPSS(key, d.testHash, digest, saltLen)
	if d.garbage {
		signature[len(signature)-1] ^= 1
	}
	rsp, err := tpm2.MarshalResponse(tpm2.Sign{}, &tpm2.SignResponse{Signature: tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgRSAPSS,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgRSAPSS, &tpm2.TPMSSignatureRSA{
			Hash: hashAlg,
			Sig:  tpm2.TPM2BPublicKeyRSA{Buffer: signature},
		}),
	}})
	if err != nil {
		return nil, err
	}
	return profileSessionResponse(nil, rsp[8:]), nil
}

// profileResponse frames a response without sessions.
func profileResponse(rc tpm2.TPMRC, params []byte) []byte {
	return frameProfileResponse(tpm2.TPMSTNoSessions, rc, params)
}

// profileSessionResponse frames a response to a command authorized by
// password.
func profileSessionResponse(handle, params []byte) []byte {
	body := binary.BigEndian.AppendUint32(slices.Clone(handle), uint32(len(params)))
	body = append(body, params...)
	return frameProfileResponse(tpm2.TPMSTSessions, tpm2.TPMRCSuccess, append(body, 0, 0, 1, 0, 0))
}

func frameProfileResponse(tag tpm2.TPMST, rc tpm2.TPMRC, body []byte) []byte {
	rsp := binary.BigEndian.AppendUint16(nil, uint16(tag))
	rsp = binary.BigEndian.AppendUint32(rsp, uint32(10+len(body)))
	rsp = binary.BigEndian.AppendUint32(rsp, uint32(rc))
	return append(rsp, body...)
}

// signPSS signs a digest made with hash with RSA-PSS (RFC 8017, section 9.1.1) and a
// salt of saltLen bytes. crypto/rsa cannot stand in for the device here: under
// fips140=only it refuses to make a salt longer than the digest.
func signPSS(key *rsa.PrivateKey, hash crypto.Hash, digest []byte, saltLen int) []byte {
	sum := func(data []byte) []byte {
		h := hash.New()
		h.Write(data)
		return h.Sum(nil)
	}
	salt := make([]byte, saltLen)
	for i := range salt {
		salt[i] = byte(i)
	}
	h := sum(slices.Concat(make([]byte, 8), digest, salt))
	db := make([]byte, key.Size()-len(h)-1)
	db[len(db)-saltLen-1] = 1
	copy(db[len(db)-saltLen:], salt)
	for i := 0; i*len(h) < len(db); i++ {
		mask := sum(binary.BigEndian.AppendUint32(slices.Clone(h), uint32(i)))
		for j := range mask {
			if at := i*len(h) + j; at < len(db) {
				db[at] ^= mask[j]
			}
		}
	}
	db[0] &= 0x7f
	encoded := new(big.Int).SetBytes(slices.Concat(db, h, []byte{0xbc}))
	return encoded.Exp(encoded, key.D, key.N).FillBytes(make([]byte, key.Size()))
}

// maxPSSSalt is the longest salt an RSA 2048 signature with SHA-256 holds: the
// one a TPM makes that fills the encoded message.
const maxPSSSalt = 256 - sha256.Size - 2

// TestProfileDevice_SignsWithTheHashOfTheCommand: the device under the tests
// takes the hash from the command and not from the length of the digest, so a
// profile read that names one hash and sends the digest of another fails.
func TestProfileDevice_SignsWithTheHashOfTheCommand(t *testing.T) {
	sign := func(digestLen int, scheme, hash tpm2.TPMAlgID) (*tpm2.SignResponse, error) {
		return tpm2.Sign{
			KeyHandle: tpm2.AuthHandle{Handle: profileTestKeyHandle, Name: tpm2.TPM2BName{Buffer: []byte("name")},
				Auth: tpm2.PasswordAuth(nil)},
			Digest: tpm2.TPM2BDigest{Buffer: make([]byte, digestLen)},
			InScheme: tpm2.TPMTSigScheme{Scheme: scheme,
				Details: tpm2.NewTPMUSigScheme(scheme, &tpm2.TPMSSchemeHash{HashAlg: hash})},
			Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck},
		}.Execute(fullProfileDevice())
	}
	for alg, size := range map[tpm2.TPMAlgID]int{tpm2.TPMAlgSHA256: 32, tpm2.TPMAlgSHA384: 48, tpm2.TPMAlgSHA512: 64} {
		signed, err := sign(size, tpm2.TPMAlgRSAPSS, alg)
		require.NoError(t, err)
		signature, err := signed.Signature.Signature.RSAPSS()
		require.NoError(t, err)
		assert.Equal(t, alg, signature.Hash)
	}
	_, err := sign(32, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgSHA384)
	assert.ErrorIs(t, err, tpm2.TPMRCSize)
	_, err = sign(32, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgSM3256)
	assert.ErrorIs(t, err, tpm2.TPMRCHash)
	_, err = sign(32, tpm2.TPMAlgRSASSA, tpm2.TPMAlgSHA256)
	assert.ErrorIs(t, err, tpm2.TPMRCScheme)
}

// fullProfileDevice is a device that signs every TLS 1.3 scheme of the table.
func fullProfileDevice() *profileDevice {
	return &profileDevice{
		algorithms: []tpm2.TPMAlgID{
			tpm2.TPMAlgRSA, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512,
			tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA, tpm2.TPMAlgECC,
		},
		curves:     []tpm2.TPMECCCurve{tpm2.TPMECCNistP256, tpm2.TPMECCNistP384, tpm2.TPMECCNistP521},
		rsaKeyBits: []int{2048, 3072},
	}
}

// TestSignatureProfile_StatesWhatTheDeviceSignsForTLS13: for each kind of
// device the profile states its algorithms and the TLS 1.3 schemes it serves.
func TestSignatureProfile_StatesWhatTheDeviceSignsForTLS13(t *testing.T) {
	ecdsa := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512}
	pss := []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512}
	pssKeyBits := map[tls.SignatureScheme][]int{
		tls.PSSWithSHA256: {2048, 3072}, tls.PSSWithSHA384: {2048, 3072}, tls.PSSWithSHA512: {2048, 3072}}
	hashes := []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512}
	curves := []tpm2.TPMECCCurve{tpm2.TPMECCNistP256, tpm2.TPMECCNistP384, tpm2.TPMECCNistP521}
	without := func(d *profileDevice, algs ...tpm2.TPMAlgID) {
		d.algorithms = slices.DeleteFunc(d.algorithms, func(a tpm2.TPMAlgID) bool { return slices.Contains(algs, a) })
	}

	for name, tc := range map[string]struct {
		change func(*profileDevice)
		want   SignatureProfile
		signs  bool // a test signature is made
	}{
		"every scheme": {
			change: func(*profileDevice) {},
			want: SignatureProfile{Hashes: hashes, Curves: curves, RSAKeyBits: []int{2048, 3072},
				RSAPSS: true, TLS13: slices.Concat(ecdsa, pss), RSAPSSKeyBits: pssKeyBits},
			signs: true,
		},
		"no RSA-PSS": {
			change: func(d *profileDevice) { without(d, tpm2.TPMAlgRSAPSS) },
			want:   SignatureProfile{Hashes: hashes, Curves: curves, RSAKeyBits: []int{2048, 3072}, TLS13: ecdsa},
		},
		"RSA-PSS with the long salt": {
			change: func(d *profileDevice) { d.saltLen = maxPSSSalt },
			want:   SignatureProfile{Hashes: hashes, Curves: curves, RSAKeyBits: []int{2048, 3072}, TLS13: ecdsa},
			signs:  true,
		},
		"RSA-PSS listed and refused": {
			change: func(d *profileDevice) {
				d.fail = map[tpm2.TPMCC]tpm2.TPMRC{tpm2.TPMCCSign: profileRCScheme}
			},
			want:  SignatureProfile{Hashes: hashes, Curves: curves, RSAKeyBits: []int{2048, 3072}, TLS13: ecdsa},
			signs: true,
		},
		"ECC only": {
			change: func(d *profileDevice) { without(d, tpm2.TPMAlgRSA, tpm2.TPMAlgRSAPSS) },
			want:   SignatureProfile{Hashes: hashes, Curves: curves, TLS13: ecdsa},
		},
		"P-256 only": {
			change: func(d *profileDevice) {
				without(d, tpm2.TPMAlgRSA, tpm2.TPMAlgRSAPSS)
				d.curves = d.curves[:1]
			},
			want: SignatureProfile{Hashes: hashes, Curves: curves[:1], TLS13: ecdsa[:1]},
		},
		"P-384 without SHA-384": {
			change: func(d *profileDevice) {
				without(d, tpm2.TPMAlgRSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512)
			},
			want: SignatureProfile{Hashes: hashes[:1], Curves: curves, TLS13: ecdsa[:1]},
		},
		"SM3-256, which Go has no hash for": {
			change: func(d *profileDevice) {
				d.algorithms = append(d.algorithms, tpm2.TPMAlgSM3256, tpm2.TPMAlgHMAC, tpm2.TPMAlgMGF1)
			},
			want: SignatureProfile{Hashes: append(slices.Clone(hashes), tpm2.TPMAlgSM3256), Curves: curves,
				RSAKeyBits: []int{2048, 3072}, RSAPSS: true, TLS13: slices.Concat(ecdsa, pss), RSAPSSKeyBits: pssKeyBits},
			signs: true,
		},
		"RSA only": {
			change: func(d *profileDevice) { without(d, tpm2.TPMAlgECC, tpm2.TPMAlgECDSA) },
			want:   SignatureProfile{Hashes: hashes, RSAKeyBits: []int{2048, 3072}, RSAPSS: true, TLS13: pss, RSAPSSKeyBits: pssKeyBits},
			signs:  true,
		},
		"RSA 1024 only": {
			change: func(d *profileDevice) {
				without(d, tpm2.TPMAlgECC, tpm2.TPMAlgECDSA)
				d.rsaKeyBits = []int{1024}
			},
			want: SignatureProfile{Hashes: hashes, RSAKeyBits: []int{1024}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			device := fullProfileDevice()
			tc.change(device)
			tpm := bareTPM(device)

			got, err := tpm.SignatureProfile()
			require.NoError(t, err)
			assert.Equal(t, &tc.want, got)
			assert.Equal(t, tc.signs, slices.Contains(device.sent, tpm2.TPMCCSign), "a test signature was made")
			assert.Equal(t, tc.signs, slices.Contains(device.sent, tpm2.TPMCCCreatePrimary), "a test key was made")
			assert.Empty(t, device.loaded, "the test key was left in the TPM")

			// The answer, "no" included, is cached, and is not the caller's to
			// change.
			device.sent = nil
			if len(got.TLS13) > 0 {
				got.TLS13[0] = 0
			}
			for scheme, bits := range got.RSAPSSKeyBits {
				bits[0] = 0
				delete(got.RSAPSSKeyBits, scheme)
			}
			again, err := tpm.SignatureProfile()
			require.NoError(t, err)
			assert.Equal(t, &tc.want, again)
			assert.Empty(t, device.sent, "the second call asked the device")
		})
	}
}

// TestSignatureProfile_ListsTheCombinationsTheDeviceAccepts: a device that has
// every algorithm and curve and refuses some of them together is listed without
// the refused ones, and each accepted RSA-PSS scheme gets a test signature with
// its smallest key.
func TestSignatureProfile_ListsTheCombinationsTheDeviceAccepts(t *testing.T) {
	const refused = profileRCValue
	for name, tc := range map[string]struct {
		verdict func(scheme, hash tpm2.TPMAlgID, param uint16) tpm2.TPMRC
		tls13   []tls.SignatureScheme
		sizes   map[tls.SignatureScheme][]int
	}{
		"one pair of each kind refused": {
			verdict: func(scheme, hash tpm2.TPMAlgID, param uint16) tpm2.TPMRC {
				if param == uint16(tpm2.TPMECCNistP384) || scheme == tpm2.TPMAlgRSAPSS && hash == tpm2.TPMAlgSHA256 {
					return refused
				}
				return tpm2.TPMRCSuccess
			},
			tls13: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP521AndSHA512,
				tls.PSSWithSHA384, tls.PSSWithSHA512},
			sizes: map[tls.SignatureScheme][]int{tls.PSSWithSHA384: {2048, 3072}, tls.PSSWithSHA512: {2048, 3072}},
		},
		"RSA-PSS with the larger key only": {
			verdict: func(scheme, _ tpm2.TPMAlgID, param uint16) tpm2.TPMRC {
				if scheme == tpm2.TPMAlgECDSA || param == 2048 {
					return refused
				}
				return tpm2.TPMRCSuccess
			},
			tls13: []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512},
			sizes: map[tls.SignatureScheme][]int{
				tls.PSSWithSHA256: {3072}, tls.PSSWithSHA384: {3072}, tls.PSSWithSHA512: {3072}},
		},
		"RSA-PSS with the smaller key only": {
			verdict: func(scheme, _ tpm2.TPMAlgID, param uint16) tpm2.TPMRC {
				if scheme == tpm2.TPMAlgECDSA || param == 3072 {
					return refused
				}
				return tpm2.TPMRCSuccess
			},
			tls13: []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512},
			sizes: map[tls.SignatureScheme][]int{
				tls.PSSWithSHA256: {2048}, tls.PSSWithSHA384: {2048}, tls.PSSWithSHA512: {2048}},
		},
		"RSA-PSS sizes that differ by hash": {
			verdict: func(scheme, hash tpm2.TPMAlgID, param uint16) tpm2.TPMRC {
				if scheme == tpm2.TPMAlgECDSA || hash == tpm2.TPMAlgSHA512 && param == 2048 {
					return refused
				}
				return tpm2.TPMRCSuccess
			},
			tls13: []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA384, tls.PSSWithSHA512},
			sizes: map[tls.SignatureScheme][]int{
				tls.PSSWithSHA256: {2048, 3072}, tls.PSSWithSHA384: {2048, 3072}, tls.PSSWithSHA512: {3072}},
		},
		"no RSA-PSS hash accepted": {
			verdict: func(scheme, _ tpm2.TPMAlgID, _ uint16) tpm2.TPMRC {
				if scheme == tpm2.TPMAlgRSAPSS {
					return refused
				}
				return tpm2.TPMRCSuccess
			},
			tls13: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512},
		},
	} {
		t.Run(name, func(t *testing.T) {
			device := fullProfileDevice()
			device.verdict = tc.verdict
			profile, err := bareTPM(device).SignatureProfile()
			require.NoError(t, err)
			assert.Equal(t, tc.tls13, profile.TLS13)
			assert.Equal(t, tc.sizes, profile.RSAPSSKeyBits)
			assert.Equal(t, len(tc.sizes) > 0, profile.RSAPSS)
			assert.Len(t, device.signed, len(tc.sizes), "one test signature for each scheme")
			for _, s := range tls13PSSSchemes {
				if sizes := tc.sizes[s.scheme]; len(sizes) > 0 {
					hash, err := s.hash.Hash()
					require.NoError(t, err)
					assert.Equal(t, sizes[0], device.signed[hash], "size of the test key for %v", hash)
				}
			}
		})
	}
}

// TestSignatureProfile_ARefusedHashEndsOnlyItsScheme: every accepted scheme gets
// a test signature, and only the ones the TPM refuses or signs with another salt
// are missing.
func TestSignatureProfile_ARefusedHashEndsOnlyItsScheme(t *testing.T) {
	for name, tc := range map[string]struct {
		refused  []tpm2.TPMAlgID
		saltLen  int
		saltLens map[crypto.Hash]int
		pss      []tls.SignatureScheme
	}{
		"SHA-256 refused": {
			refused: []tpm2.TPMAlgID{tpm2.TPMAlgSHA256},
			pss:     []tls.SignatureScheme{tls.PSSWithSHA384, tls.PSSWithSHA512},
		},
		"SHA-256 and SHA-384 refused": {
			refused: []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384},
			pss:     []tls.SignatureScheme{tls.PSSWithSHA512},
		},
		"SHA-256 and SHA-512 refused": {
			refused: []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA512},
			pss:     []tls.SignatureScheme{tls.PSSWithSHA384},
		},
		"every hash refused": {
			refused: []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512},
		},
		"SHA-256 refused, the long salt with the others": {
			refused: []tpm2.TPMAlgID{tpm2.TPMAlgSHA256}, saltLen: maxPSSSalt,
		},
		"the long salt": {
			saltLen: maxPSSSalt,
		},
		"the long salt with SHA-256": {
			saltLens: map[crypto.Hash]int{crypto.SHA256: maxPSSSalt},
			pss:      []tls.SignatureScheme{tls.PSSWithSHA384, tls.PSSWithSHA512},
		},
		"the long salt with SHA-384": {
			saltLens: map[crypto.Hash]int{crypto.SHA384: maxPSSSalt},
			pss:      []tls.SignatureScheme{tls.PSSWithSHA256, tls.PSSWithSHA512},
		},
	} {
		t.Run(name, func(t *testing.T) {
			device := fullProfileDevice()
			device.algorithms = slices.DeleteFunc(device.algorithms, func(a tpm2.TPMAlgID) bool { return a == tpm2.TPMAlgECDSA })
			device.saltLen, device.saltLens = tc.saltLen, tc.saltLens
			device.signVerdict = func(hash tpm2.TPMAlgID) tpm2.TPMRC {
				if slices.Contains(tc.refused, hash) {
					return profileRCScheme
				}
				return tpm2.TPMRCSuccess
			}
			profile, err := bareTPM(device).SignatureProfile()
			require.NoError(t, err)
			assert.Equal(t, tc.pss, profile.TLS13)
			assert.Equal(t, len(tc.pss) > 0, profile.RSAPSS)
			assert.ElementsMatch(t, tc.pss, slices.Collect(maps.Keys(profile.RSAPSSKeyBits)), "schemes with a key size")
			signs := 0
			for _, cc := range device.sent {
				if cc == tpm2.TPMCCSign {
					signs++
				}
			}
			assert.Equal(t, len(tls13PSSSchemes), signs, "test signatures")
			assert.Empty(t, device.loaded, "a test key was left in the TPM")
		})
	}
}

// TestSignatureProfile_DeviceErrorIsNotAnAnswer: an error that says nothing
// about RSA-PSS is returned, leaves no key behind that the TPM would flush and
// is not cached: the next call reads the device again.
func TestSignatureProfile_DeviceErrorIsNotAnAnswer(t *testing.T) {
	failFor := func(failing tpm2.TPMAlgID) func(scheme, hash tpm2.TPMAlgID, param uint16) tpm2.TPMRC {
		return func(scheme, _ tpm2.TPMAlgID, _ uint16) tpm2.TPMRC {
			if scheme == failing {
				return tpm2.TPMRCFailure
			}
			return tpm2.TPMRCSuccess
		}
	}
	for name, tc := range map[string]struct {
		breaks func(*profileDevice)
		want   error
		leaves bool // the TPM refuses to flush
	}{
		"algorithms": {
			breaks: func(d *profileDevice) { d.fail[tpm2.TPMCCGetCapability] = tpm2.TPMRCFailure },
			want:   tpm2.TPMRCFailure,
		},
		"RSA sizes": {
			breaks: func(d *profileDevice) { d.fail[tpm2.TPMCCTestParms] = tpm2.TPMRCFailure },
			want:   tpm2.TPMRCFailure,
		},
		"ECDSA pair": {
			breaks: func(d *profileDevice) { d.verdict = failFor(tpm2.TPMAlgECDSA) },
			want:   tpm2.TPMRCFailure,
		},
		"RSA-PSS hash": {
			breaks: func(d *profileDevice) { d.verdict = failFor(tpm2.TPMAlgRSAPSS) },
			want:   tpm2.TPMRCFailure,
		},
		"create": {
			breaks: func(d *profileDevice) { d.fail[tpm2.TPMCCCreatePrimary] = tpm2.TPMRCObjectMemory },
			want:   tpm2.TPMRCObjectMemory,
		},
		"sign": {
			breaks: func(d *profileDevice) { d.fail[tpm2.TPMCCSign] = tpm2.TPMRCFailure },
			want:   tpm2.TPMRCFailure,
		},
		"signature that does not verify": {
			breaks: func(d *profileDevice) { d.garbage = true },
			want:   errPSSTestVerify,
		},
		"flush": {
			breaks: func(d *profileDevice) { d.fail[tpm2.TPMCCFlushContext] = tpm2.TPMRCFailure },
			want:   errPSSTestKey,
			leaves: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			device := fullProfileDevice()
			device.fail = map[tpm2.TPMCC]tpm2.TPMRC{}
			tc.breaks(device)
			tpm := bareTPM(device)

			profile, err := tpm.SignatureProfile()
			require.ErrorIs(t, err, tc.want)
			assert.Nil(t, profile)
			if !tc.leaves {
				assert.Empty(t, device.loaded, "the test key was left in the TPM")
			}

			device.fail, device.garbage, device.verdict = nil, false, nil
			profile, err = tpm.SignatureProfile()
			require.NoError(t, err)
			assert.True(t, profile.RSAPSS, "the error was cached as an answer")
		})
	}
}

// hookedDevice calls before with the command code of each command, before the
// transport it wraps sends it.
type hookedDevice struct {
	transport.TPM
	before func(tpm2.TPMCC)
}

func (d *hookedDevice) Send(cmd []byte) ([]byte, error) {
	d.before(tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])))
	return d.TPM.Send(cmd)
}

// TestSignatureProfile_HoldsTheOperationLock: the test key takes one of the
// object slots an operation reserves, so the lock is held for as long as the
// key is in the TPM, and is free afterwards.
func TestSignatureProfile_HoldsTheOperationLock(t *testing.T) {
	device := fullProfileDevice()
	hooked := &hookedDevice{TPM: device}
	tpm := bareTPM(hooked)
	free := func() bool {
		if !tpm.operations.mu.TryLock() {
			return false
		}
		tpm.operations.mu.Unlock()
		return true
	}
	hooked.before = func(cc tpm2.TPMCC) { assert.False(t, free(), "%v was sent outside the operation lock", cc) }

	_, err := tpm.SignatureProfile()
	require.NoError(t, err)
	require.Contains(t, device.sent, tpm2.TPMCCCreatePrimary)
	assert.True(t, free(), "the read kept the operation lock")
}

// TestSignatureProfile_CachedReadDoesNotWait: a profile that is cached is
// returned while another operation holds the lock.
func TestSignatureProfile_CachedReadDoesNotWait(t *testing.T) {
	tpm := bareTPM(fullProfileDevice())
	want, err := tpm.SignatureProfile()
	require.NoError(t, err)

	defer tpm.lockSessions()()
	read := make(chan *SignatureProfile, 1)
	go func() {
		got, err := tpm.SignatureProfile()
		assert.NoError(t, err)
		read <- got
	}()
	select {
	case got := <-read:
		assert.Equal(t, want, got)
	case <-time.After(10 * time.Second):
		t.Fatal("a cached profile waited for the operation lock")
	}
}

// TestSignatureProfile_IsReadAgainForANewTransport: the profile of the TPM a
// reopen replaced is not served for the new one.
func TestSignatureProfile_IsReadAgainForANewTransport(t *testing.T) {
	tpm := bareTPM(fullProfileDevice())
	profile, err := tpm.SignatureProfile()
	require.NoError(t, err)
	require.True(t, profile.RSAPSS)

	long := fullProfileDevice()
	long.saltLen = maxPSSSalt
	require.NoError(t, tpm.installTransport(long, nil, nil, nil))
	profile, err = tpm.SignatureProfile()
	require.NoError(t, err)
	assert.False(t, profile.RSAPSS)
}

// TestCapabilityReads_NoTransport: a TPM without a transport answers none of
// the capability reads, a TPM that answered them before it was closed or lost
// its transport included.
func TestCapabilityReads_NoTransport(t *testing.T) {
	reads := map[string]func(*TPM2) error{
		"Capabilities":     func(tpm *TPM2) error { _, err := tpm.Capabilities(); return err },
		"IsFIPS140_2":      func(tpm *TPM2) error { _, err := tpm.IsFIPS140_2(); return err },
		"SignatureProfile": func(tpm *TPM2) error { _, err := tpm.SignatureProfile(); return err },
		"SupportedRSAKeyBits": func(tpm *TPM2) error {
			if tpm.SupportedRSAKeyBits() == nil {
				return ErrTransportNotInitialized
			}
			return nil
		},
	}
	for name, without := range map[string]func(*testing.T) *TPM2{
		"never opened": func(*testing.T) *TPM2 { return &TPM2{} },
		"used, then closed": func(t *testing.T) *TPM2 {
			tpm := bareTPM(fullProfileDevice())
			tpm.conn = &closeRecorder{}
			for name, read := range reads {
				require.NoError(t, read(tpm), name)
			}
			require.NoError(t, tpm.Close())
			assert.Nil(t, tpm.deviceCaps.Load())
			assert.Nil(t, tpm.rsaKeyBits.Load())
			return tpm
		},
		"used, then without its transport": func(t *testing.T) *TPM2 {
			tpm := bareTPM(fullProfileDevice())
			for name, read := range reads {
				require.NoError(t, read(tpm), name)
			}
			tpm.transport = nil
			return tpm
		},
	} {
		t.Run(name, func(t *testing.T) {
			tpm := without(t)
			for name, read := range reads {
				assert.ErrorIs(t, read(tpm), ErrTransportNotInitialized, name)
			}
		})
	}
}

// TestClose_EndsAQueryInFlight: an answer a query publishes after Close is not
// served when the TPM is used again.
func TestClose_EndsAQueryInFlight(t *testing.T) {
	device := fullProfileDevice()
	tpm := bareTPM(device)
	first, err := tpm.Capabilities()
	require.NoError(t, err)
	inFlight := tpm.deviceCaps.Load()
	require.NoError(t, tpm.Close())
	tpm.deviceCaps.Store(inFlight)
	// Attached by hand: Open would drop the late answer itself.
	tpm.transport = liveTransportFor(device)

	again, err := tpm.Capabilities()
	require.NoError(t, err)
	assert.NotSame(t, first, again)
}

// TestCapabilityReads_ShareOneRead: the functions that state the algorithms and
// curves answer from the same read, on a TPM without ECC too, and the FIPS mode
// is asked once.
// TestClose_WaitsForARunningProfileRead: Close flushes every transient object
// and ends the connection, so it leaves a read whose test key is in the TPM to
// finish: that read signs, flushes its own key and gets its answer before Close
// sends a command.
func TestClose_WaitsForARunningProfileRead(t *testing.T) {
	device := fullProfileDevice()
	keyLoaded, resume := make(chan struct{}), make(chan struct{})
	duringPause := make(chan tpm2.TPMCC, 16)
	var held, paused atomic.Bool
	tpm := bareTPM(device)
	// The hook stands outside the serialised transport: a command Close sends
	// during the pause is seen, not queued behind the paused one.
	tpm.transport = &liveTransport{inner: &hookedDevice{TPM: serialise(device), before: func(cc tpm2.TPMCC) {
		switch {
		case cc == tpm2.TPMCCSign && !held.Swap(true):
			paused.Store(true)
			close(keyLoaded)
			<-resume
		case paused.Load():
			duringPause <- cc
		}
	}}}

	var profile *SignatureProfile
	var readErr error
	read := make(chan struct{})
	go func() {
		defer close(read)
		profile, readErr = tpm.SignatureProfile()
	}()
	<-keyLoaded
	closed := make(chan error, 1)
	go func() { closed <- tpm.Close() }()
	select {
	case cc := <-duringPause:
		t.Errorf("Close sent %v while the test key was in use", cc)
	case err := <-closed:
		t.Errorf("Close returned (%v) while the test key was in use", err)
		closed <- err
	case <-time.After(200 * time.Millisecond):
	}
	paused.Store(false)
	close(resume)
	<-read
	require.NoError(t, <-closed)

	require.NoError(t, readErr)
	assert.True(t, profile.RSAPSS)
	require.GreaterOrEqual(t, len(device.sent), 4)
	assert.Equal(t, []tpm2.TPMCC{tpm2.TPMCCCreatePrimary, tpm2.TPMCCSign, tpm2.TPMCCFlushContext, tpm2.TPMCCGetCapability},
		device.sent[len(device.sent)-4:], "the read flushes its own key, then Close looks for transient objects")
}

// TestClose_LetsGoOfTheTransport: a closed TPM2 sends nothing more, not even on
// a transport the caller supplied, which stays open for the caller.
func TestClose_LetsGoOfTheTransport(t *testing.T) {
	flush := func(on transport.TPM) error {
		_, err := tpm2.FlushContext{FlushHandle: profileTestKeyHandle}.Execute(on)
		return err
	}
	for name, open := range map[string]func(*TPM2){
		"supplied by the caller": func(tpm *TPM2) { tpm.callerTransport = true },
		"opened here":            func(tpm *TPM2) { tpm.conn = &closeRecorder{} },
		"installed bare":         func(tpm *TPM2) { tpm.transport = tpm.transport.(*liveTransport).inner },
	} {
		t.Run(name, func(t *testing.T) {
			device := fullProfileDevice()
			tpm := bareTPM(device)
			open(tpm)
			_, err := tpm.SignatureProfile()
			require.NoError(t, err)
			require.True(t, tpm.CanSeal())
			require.NoError(t, tpm.Close())
			sent := len(device.sent)

			_, err = tpm.SignatureProfile()
			assert.ErrorIs(t, err, ErrTransportNotInitialized)
			_, err = tpm.Capabilities()
			assert.ErrorIs(t, err, ErrTransportNotInitialized)
			_, err = tpm.IsFIPS140_2()
			assert.ErrorIs(t, err, ErrTransportNotInitialized)
			assert.Nil(t, tpm.SupportedRSAKeyBits())
			assert.False(t, tpm.CanSeal())
			require.NotNil(t, tpm.Transport())
			assert.ErrorIs(t, flush(tpm.Transport()), ErrTransportNotInitialized)
			assert.NoError(t, tpm.Close(), "closing twice")
			assert.Len(t, device.sent, sent, "a closed TPM2 sends nothing")

			require.NoError(t, flush(device), "the device still answers its owner")
			require.NoError(t, tpm.installTransport(serialise(device), nil, nil, nil))
			_, err = tpm.SignatureProfile()
			assert.NoError(t, err, "a new transport ends the closed state")
		})
	}
}

func TestCapabilityReads_ShareOneRead(t *testing.T) {
	device := fullProfileDevice()
	device.algorithms = []tpm2.TPMAlgID{tpm2.TPMAlgRSA, tpm2.TPMAlgSHA256}
	tpm := bareTPM(device)

	algorithms, err := tpm.SupportedAlgorithms()
	require.NoError(t, err)
	assert.Equal(t, []string{"RSA", "SHA-256"}, algorithms)
	read := len(device.sent)

	curves, err := tpm.SupportedECCCurves()
	require.NoError(t, err)
	assert.Empty(t, curves)
	_, err = tpm.Capabilities()
	require.NoError(t, err)
	assert.Len(t, device.sent, read, "the device was asked again")

	for range 2 {
		fips, err := tpm.IsFIPS140_2()
		require.NoError(t, err)
		assert.False(t, fips)
		assert.Len(t, device.sent, read+1, "the FIPS mode takes one command, once")
	}
}

// slowDevice takes a moment for each command, so that concurrent callers find
// the caches cold, and fails its first TPM2_CreatePrimary commands. It counts
// what a second probe would add.
type slowDevice struct {
	*profileDevice
	refusals int
}

func (d *slowDevice) Send(cmd []byte) ([]byte, error) {
	time.Sleep(time.Millisecond)
	if d.refusals > 0 && tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) == tpm2.TPMCCCreatePrimary {
		d.refusals--
		return profileResponse(tpm2.TPMRCObjectMemory, nil), nil
	}
	return d.profileDevice.Send(cmd)
}

// TestCapabilityReads_ConcurrentCallersShareOneRead: callers that find the
// caches cold at the same time cause one read of the device between them. A
// read that failed is one caller's error, and the next caller reads again.
func TestCapabilityReads_ConcurrentCallersShareOneRead(t *testing.T) {
	const callers = 16
	for name, refusals := range map[string]int{"first read succeeds": 0, "first read fails": 1} {
		t.Run(name, func(t *testing.T) {
			device := &slowDevice{profileDevice: fullProfileDevice(), refusals: refusals}
			tpm := bareTPM(serialise(device))

			start := make(chan struct{})
			var failed atomic.Int32
			var entries sync.Map
			var wg sync.WaitGroup
			for range callers {
				wg.Go(func() {
					<-start
					if profile, err := tpm.SignatureProfile(); err != nil {
						assert.ErrorIs(t, err, tpm2.TPMRCObjectMemory)
						failed.Add(1)
					} else {
						assert.True(t, profile.RSAPSS)
					}
				})
				wg.Go(func() {
					<-start
					caps, err := tpm.Capabilities()
					assert.NoError(t, err)
					entries.Store(caps, true)
				})
				wg.Go(func() {
					<-start
					assert.Equal(t, []int{2048, 3072}, tpm.SupportedRSAKeyBits())
				})
				wg.Go(func() {
					<-start
					_, err := tpm.IsFIPS140_2()
					assert.NoError(t, err)
				})
			}
			close(start)
			wg.Wait()

			assert.EqualValues(t, refusals, failed.Load(), "a failed read is the error of the caller that made it")
			shared := 0
			entries.Range(func(any, any) bool { shared++; return true })
			assert.Equal(t, 1, shared, "callers got capabilities from different reads")
			sent := map[tpm2.TPMCC]int{}
			for _, cc := range device.sent {
				sent[cc]++
			}
			assert.Equal(t, len(tls13PSSSchemes), sent[tpm2.TPMCCCreatePrimary], "test keys made")
			assert.Equal(t, len(tls13PSSSchemes), sent[tpm2.TPMCCSign], "test signatures")
			assert.Equal(t, len(tls13PSSSchemes), sent[tpm2.TPMCCFlushContext], "test keys flushed")
			assert.Equal(t, 3, sent[tpm2.TPMCCGetCapability], "algorithms, curves and FIPS mode")
			// The RSA sizes are cached by themselves; the schemes are part of
			// the profile and are offered again after a profile read failed.
			schemes := len(tls13ECDSASchemes) + len(tls13PSSSchemes)*len(device.rsaKeyBits)
			assert.Equal(t, len(definedRSAKeyBits)+schemes*(1+refusals),
				sent[tpm2.TPMCCTestParms], "RSA sizes and TLS 1.3 schemes")
		})
	}
}

// TestIsFIPS140_2_ConcurrentCallersShareOneRead: with the capabilities already
// cached nothing but the FIPS mode is left to read, and it is read once.
func TestIsFIPS140_2_ConcurrentCallersShareOneRead(t *testing.T) {
	device := &slowDevice{profileDevice: fullProfileDevice()}
	tpm := bareTPM(serialise(device))
	_, err := tpm.Capabilities()
	require.NoError(t, err)
	read := len(device.sent)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			<-start
			_, err := tpm.IsFIPS140_2()
			assert.NoError(t, err)
		})
	}
	close(start)
	wg.Wait()
	assert.Len(t, device.sent, read+1)
}

// TestSupportedRSAKeyBits_DeviceErrorIsNotCached: sizes a failing device did
// not answer for are asked again.
func TestSupportedRSAKeyBits_DeviceErrorIsNotCached(t *testing.T) {
	device := fullProfileDevice()
	device.fail = map[tpm2.TPMCC]tpm2.TPMRC{tpm2.TPMCCTestParms: tpm2.TPMRCFailure}
	tpm := bareTPM(device)
	assert.Empty(t, tpm.SupportedRSAKeyBits())

	device.fail = nil
	assert.Equal(t, []int{2048, 3072}, tpm.SupportedRSAKeyBits())
}

// TestRSAKeyBits_CallerOwnsTheResult: the sizes a caller gets, as a result or in
// a refusal, are its own. Changing them changes nothing in the cache or in the
// sizes TPM 2.0 defines.
func TestRSAKeyBits_CallerOwnsTheResult(t *testing.T) {
	tpm := bareTPM(fullProfileDevice())
	want := []int{2048, 3072}
	supported := tpm.SupportedRSAKeyBits()
	require.Equal(t, want, supported)
	clear(supported)
	assert.Equal(t, want, tpm.SupportedRSAKeyBits())

	defined := slices.Clone(definedRSAKeyBits)
	t.Cleanup(func() { definedRSAKeyBits = defined })
	refusal := func(err error) []int {
		var size *KeySizeNotSupportedError
		require.ErrorAs(t, err, &size)
		return size.Supported
	}
	refusals := map[string]struct {
		refuse func() error
		want   []int
	}{
		"template": {
			refuse: func() error { _, err := KeyTemplateSpec{KeyBits: 512}.Template(); return err },
			want:   defined,
		},
		"DevID template": {
			refuse: func() error {
				_, err := DevIDTemplateSpec{Kind: DevIDKeySigning, KeyBits: 512}.Template()
				return err
			},
			want: defined,
		},
		"key template": {
			refuse: func() error { _, err := tpm.KeyTemplate(KeyTemplateSpec{KeyBits: 1024}); return err },
			want:   want,
		},
	}
	for name, tc := range refusals {
		t.Run(name, func(t *testing.T) {
			sizes := refusal(tc.refuse())
			require.Equal(t, tc.want, sizes)
			clear(sizes)
			assert.Equal(t, tc.want, refusal(tc.refuse()))
		})
	}
}

// TestFlushTestKey_RetriesABusyDevice: one refused flush does not leave the
// test key behind.
func TestFlushTestKey_RetriesABusyDevice(t *testing.T) {
	device := &flushDevice{profileDevice: fullProfileDevice(), refusals: 1}
	profile, err := bareTPM(serialise(device)).SignatureProfile()
	require.NoError(t, err)
	assert.True(t, profile.RSAPSS)
	assert.Empty(t, device.loaded)
}

// TestFlushTestKey_LostResponseIsNotSentAgain: the TPM ran a flush whose
// response is lost, so its handle may name another object by now. It is not
// flushed a second time, and the error is no answer about the device.
func TestFlushTestKey_LostResponseIsNotSentAgain(t *testing.T) {
	device := &flushDevice{profileDevice: fullProfileDevice(), losses: 1}
	tpm := bareTPM(serialise(device))
	_, err := tpm.SignatureProfile()
	require.ErrorIs(t, err, errPSSTestKey)
	require.ErrorIs(t, err, errResponseLost)
	otherCommand := func(cc tpm2.TPMCC) bool { return cc != tpm2.TPMCCFlushContext }
	assert.Len(t, slices.DeleteFunc(slices.Clone(device.sent), otherCommand), 1, "the key was flushed again")

	profile, err := tpm.SignatureProfile()
	require.NoError(t, err)
	assert.True(t, profile.RSAPSS)
}

var errResponseLost = errors.New("response lost")

// flushDevice declines its first TPM2_FlushContext commands with a retry
// warning, without running them, and loses the response of the next ones,
// which it ran.
type flushDevice struct {
	*profileDevice
	refusals int
	losses   int
}

func (d *flushDevice) Send(cmd []byte) ([]byte, error) {
	flush := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) == tpm2.TPMCCFlushContext
	if flush && d.refusals > 0 {
		d.refusals--
		return profileResponse(tpm2.TPMRCRetry, nil), nil
	}
	rsp, err := d.profileDevice.Send(cmd)
	if flush && d.losses > 0 {
		d.losses--
		return nil, errResponseLost
	}
	return rsp, err
}
