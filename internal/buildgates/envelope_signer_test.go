package buildgates

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const (
	envelopeModule = "github.com/jeremyhahn/go-xkms"

	// envelopeQuantumPackage declares MLDSAPrivateKey, the module's own
	// concrete ML-DSA key.
	envelopeQuantumPackage = envelopeModule + "/pkg/keyprovider/quantum"
)

// envelopePackages sign or verify an envelope: an image, a reference value, an
// attestation result, a checkpoint, an XKMS message, a JWT, a DPoP proof.
var envelopePackages = []string{
	"pkg/image",
	"pkg/attestation/refvalue",
	"pkg/attestation/results",
	"pkg/ca/checkpoint",
	"pkg/xkms",
	"pkg/encoding/jwt",
	"pkg/oidc",
	"pkg/webauthn",
}

// envelopeKeyExemptions are the exported names that take a private key type
// and sign no envelope with it, each with the reason.
var envelopeKeyExemptions = map[string]string{
	"pkg/encoding/jwt.NewXKMSSigner":                "signs through the crypto.Signer of its other getter; the key getter is only stored",
	"pkg/encoding/jwt.NewXKMSVerifier":              "verifies; only the public half of the key is read",
	"pkg/xkms.CompareOpaqueKeyEquality":             "compares public halves and signs nothing",
	"pkg/xkms.PIVKeyImporter.ImportPIVKey":          "imports the key into a PIV slot and signs nothing",
	"pkg/xkms.softwarePIVKeyGenerator.ImportPIVKey": "imports the key into the software PIV store and signs nothing",
}

// envelopeKeyUse is one exported name whose type reaches a private key type.
type envelopeKeyUse struct {
	symbol string // package path below the module, then the exported name
	key    string // the private key type
}

// envelopeKeyWalker collects the private key types the exported API of one
// package takes or holds.
type envelopeKeyWalker struct {
	pkg    *types.Package
	symbol string
	seen   map[string]bool // named type and direction, for the current symbol
	found  map[envelopeKeyUse]bool
}

// concretePrivateKey reports whether obj is a private key type whose value is
// the key itself.
func concretePrivateKey(obj *types.TypeName) bool {
	if obj.Pkg() == nil {
		return false
	}
	if obj.Pkg().Path() == envelopeQuantumPackage {
		return obj.Name() == "MLDSAPrivateKey"
	}
	if obj.Name() != "PrivateKey" {
		return false
	}
	switch p := obj.Pkg().Path(); p {
	case "crypto/rsa", "crypto/ecdsa", "crypto/ed25519":
		return true
	default:
		return strings.HasPrefix(path.Base(p), "mldsa")
	}
}

// walk follows typ. input tells whether the caller hands the value in: then
// crypto.PrivateKey, which any key satisfies, counts as well.
func (w *envelopeKeyWalker) walk(typ types.Type, input bool) {
	switch t := types.Unalias(typ).(type) {
	case *types.Pointer:
		w.walk(t.Elem(), input)
	case *types.Slice:
		w.walk(t.Elem(), input)
	case *types.Array:
		w.walk(t.Elem(), input)
	case *types.Chan:
		w.walk(t.Elem(), input)
	case *types.Map:
		w.walk(t.Key(), input)
		w.walk(t.Elem(), input)
	case *types.Tuple:
		for v := range t.Variables() {
			w.walk(v.Type(), input)
		}
	case *types.Signature:
		// What a function handed in returns is handed in too.
		w.walk(t.Params(), !input)
		w.walk(t.Results(), input)
	case *types.Struct:
		for f := range t.Fields() {
			if f.Exported() {
				w.walk(f.Type(), input)
			}
		}
	case *types.Interface:
		for m := range t.Methods() {
			if m.Exported() {
				w.walk(m.Type(), input)
			}
		}
		for e := range t.EmbeddedTypes() {
			w.walk(e, input)
		}
	case *types.Union:
		for term := range t.Terms() {
			w.walk(term.Type(), input)
		}
	case *types.TypeParam:
		w.walk(t.Constraint(), input)
	case *types.Named:
		w.walkNamed(t, input)
	}
}

func (w *envelopeKeyWalker) walkNamed(t *types.Named, input bool) {
	for arg := range t.TypeArgs().Types() {
		w.walk(arg, input)
	}
	obj := t.Obj()
	if concretePrivateKey(obj) {
		w.found[envelopeKeyUse{w.symbol, types.TypeString(t, nil)}] = true
		return
	}
	if obj.Pkg() == nil {
		return
	}
	if obj.Pkg().Path() == "crypto" && obj.Name() == "PrivateKey" {
		if input {
			w.found[envelopeKeyUse{w.symbol, "crypto.PrivateKey"}] = true
		}
		return
	}
	// The package's own types are read under their own names. A type of
	// another module, such as tls.Config, is not this API.
	if obj.Pkg() == w.pkg || !within(obj.Pkg().Path(), envelopeModule) {
		return
	}
	// An interface of another package, such as a backend, is itself a handle:
	// the keys stay behind it.
	if types.IsInterface(t) {
		return
	}
	id := fmt.Sprintf("%s %t", types.TypeString(t, nil), input)
	if w.seen[id] {
		return
	}
	w.seen[id] = true
	w.walk(t.Underlying(), input)
}

// add walks one exported name.
func (w *envelopeKeyWalker) add(symbol string, typ types.Type, input bool) {
	w.symbol, w.seen = symbol, map[string]bool{}
	w.walk(typ, input)
}

// addSignature walks a declared function or method: its parameters are handed
// in, its results are not.
func (w *envelopeKeyWalker) addSignature(symbol string, sig *types.Signature) {
	w.add(symbol, sig, false)
	for p := range sig.TypeParams().TypeParams() {
		w.add(symbol, p.Constraint(), true)
	}
}

// envelopeKeyUses returns the exported functions, methods, fields and
// variables of pkg whose type reaches a private key type, sorted.
func envelopeKeyUses(pkg *types.Package) []envelopeKeyUse {
	w := &envelopeKeyWalker{pkg: pkg, found: map[envelopeKeyUse]bool{}}
	prefix := strings.TrimPrefix(pkg.Path(), envelopeModule+"/") + "."
	for _, name := range pkg.Scope().Names() {
		switch obj := pkg.Scope().Lookup(name).(type) {
		case *types.Func:
			if obj.Exported() {
				w.addSignature(prefix+name, obj.Signature())
			}
		case *types.Var:
			if obj.Exported() {
				w.add(prefix+name, obj.Type(), true)
			}
		case *types.TypeName:
			// An exported function can hand out an unexported type, so the
			// exported methods and fields of every type are read.
			w.addType(prefix+name, obj)
		}
	}
	uses := make([]envelopeKeyUse, 0, len(w.found))
	for use := range w.found {
		uses = append(uses, use)
	}
	sort.Slice(uses, func(i, j int) bool {
		if uses[i].symbol != uses[j].symbol {
			return uses[i].symbol < uses[j].symbol
		}
		return uses[i].key < uses[j].key
	})
	return uses
}

func (w *envelopeKeyWalker) addType(symbol string, obj *types.TypeName) {
	if named, ok := obj.Type().(*types.Named); ok {
		for m := range named.Methods() {
			if m.Exported() {
				w.addSignature(symbol+"."+m.Name(), m.Signature())
			}
		}
	}
	switch t := obj.Type().Underlying().(type) {
	case *types.Struct:
		for f := range t.Fields() {
			if f.Exported() {
				w.add(symbol+"."+f.Name(), f.Type(), true)
			}
		}
	case *types.Interface:
		for m := range t.Methods() {
			if m.Exported() {
				w.addSignature(symbol+"."+m.Name(), m.Signature())
			}
		}
	default:
		w.add(symbol, t, true)
	}
}

// exportDataImporter reads the types of patterns and of all they import from
// the compiler's export data.
func exportDataImporter(t *testing.T, tags string, patterns ...string) types.Importer {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-export", "-deps", "-json=ImportPath,Export", "-tags=" + tags}, patterns...)...)
	cmd.Dir = repoRoot
	cmd.Env = envWithoutGoTestPkgs()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -export %s: %v\n%s", strings.Join(patterns, " "), err, stderr.String())
	}
	files := map[string]string{}
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p struct{ ImportPath, Export string }
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("read go list -export: %v", err)
		}
		files[p.ImportPath] = p.Export
	}
	return importer.ForCompiler(token.NewFileSet(), "gc", func(p string) (io.ReadCloser, error) {
		if files[p] == "" {
			return nil, fmt.Errorf("no export data for %s", p)
		}
		return os.Open(files[p])
	})
}

// TestEnvelopeSigners_TakeNoConcreteKey keeps every envelope package signing
// through crypto.Signer or crypto.MessageSigner (docs/plans/3509.md): no
// exported function, method or field takes or holds a private key, so a key
// that never leaves its backend can sign each envelope.
func TestEnvelopeSigners_TakeNoConcreteKey(t *testing.T) {
	patterns := make([]string, len(envelopePackages))
	for i, p := range envelopePackages {
		patterns[i] = "./" + p
	}
	imp := exportDataImporter(t, "", patterns...)
	used := map[string]bool{}
	for _, p := range envelopePackages {
		pkg, err := imp.Import(envelopeModule + "/" + p)
		if err != nil {
			t.Fatalf("load %s: %v", p, err)
		}
		if len(pkg.Scope().Names()) == 0 {
			t.Errorf("%s declares nothing: the gate looks at the wrong package", p)
		}
		for _, use := range envelopeKeyUses(pkg) {
			if envelopeKeyExemptions[use.symbol] != "" {
				used[use.symbol] = true
				continue
			}
			t.Errorf("%s reaches %s: take a crypto.Signer or crypto.MessageSigner", use.symbol, use.key)
		}
	}
	for symbol := range envelopeKeyExemptions {
		if !used[symbol] {
			t.Errorf("%s is exempt and takes no private key: remove the exemption", symbol)
		}
	}
}

// envelopeFixture breaks the rule once in each way the gate knows, beside
// names that keep it.
const envelopeFixture = `package fixture

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"

	"example.test/mldsa"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
)

type Config struct {
	RSA    *rsa.PrivateKey
	Any    crypto.PrivateKey
	Signer crypto.Signer
	Public *rsa.PublicKey
	TLS    *tls.Config
	hidden *rsa.PrivateKey
}

type Signer struct{ key *ecdsa.PrivateKey }

func (s *Signer) Sign(key crypto.PrivateKey, msg []byte) ([]byte, error)  { return nil, nil }
func (s *Signer) SignWith(key crypto.MessageSigner, msg []byte) error     { return nil }
func (s *Signer) sign(key *rsa.PrivateKey) error                          { return nil }

type Store interface{ Put(keys map[string]ed25519.PrivateKey) }

type KeyFunc func(id string) (crypto.PrivateKey, error)

type nested struct{ Inner struct{ Key *mldsa.PrivateKey } }

type alias = ecdsa.PrivateKey

func New(c *Config) *Signer                                   { return nil }
func Getter(get func(string) (crypto.PrivateKey, error))      {}
func Generic[K *rsa.PrivateKey | *ecdsa.PrivateKey](key K)    {}
func Aliased(keys ...*alias)                                  {}
func Generate() (*ecdsa.PrivateKey, error)                    { return nil, nil }
func Load() (crypto.PrivateKey, error)                        { return nil, nil }
func Verify(pub crypto.PublicKey) error                       { return nil }
func internal(key *rsa.PrivateKey)                            {}
func Quantum(key *quantum.MLDSAPrivateKey)                    {}
func QuantumPublic(key *quantum.MLDSAPublicKey)               {}

var Default ed25519.PrivateKey
`

// fixtureImporter adds stand-in ML-DSA packages to the standard library.
type fixtureImporter struct {
	types.Importer
	standIns []*types.Package
}

func (f fixtureImporter) Import(p string) (*types.Package, error) {
	for _, pkg := range f.standIns {
		if p == pkg.Path() {
			return pkg, nil
		}
	}
	return f.Importer.Import(p)
}

// TestEnvelopeKeyUses_FindsAViolation shows the gate a package that breaks its
// rule.
func TestEnvelopeKeyUses_FindsAViolation(t *testing.T) {
	fset := token.NewFileSet()
	check := func(p, src string, imp types.Importer) *types.Package {
		t.Helper()
		file, err := parser.ParseFile(fset, p+".go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg, err := (&types.Config{Importer: imp}).Check(p, fset, []*ast.File{file}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return pkg
	}
	std := exportDataImporter(t, "", "crypto/tls")
	mldsa := check("example.test/mldsa", "package mldsa\n\ntype PrivateKey struct{}\n", std)
	quantum := check(envelopeQuantumPackage, "package quantum\n\ntype MLDSAPrivateKey struct{}\n\ntype MLDSAPublicKey struct{}\n", std)
	pkg := check(envelopeModule+"/fixture", envelopeFixture, fixtureImporter{std, []*types.Package{mldsa, quantum}})

	want := []envelopeKeyUse{
		{"fixture.Aliased", "crypto/ecdsa.PrivateKey"},
		{"fixture.Config.Any", "crypto.PrivateKey"},
		{"fixture.Config.RSA", "crypto/rsa.PrivateKey"},
		{"fixture.Default", "crypto/ed25519.PrivateKey"},
		{"fixture.Generate", "crypto/ecdsa.PrivateKey"},
		{"fixture.Generic", "crypto/ecdsa.PrivateKey"},
		{"fixture.Generic", "crypto/rsa.PrivateKey"},
		{"fixture.Getter", "crypto.PrivateKey"},
		{"fixture.KeyFunc", "crypto.PrivateKey"},
		{"fixture.Quantum", envelopeQuantumPackage + ".MLDSAPrivateKey"},
		{"fixture.Signer.Sign", "crypto.PrivateKey"},
		{"fixture.Store.Put", "crypto/ed25519.PrivateKey"},
		{"fixture.nested.Inner", "example.test/mldsa.PrivateKey"},
	}
	if got := envelopeKeyUses(pkg); !reflect.DeepEqual(got, want) {
		t.Errorf("found:\n%v\nwant:\n%v", got, want)
	}
}
