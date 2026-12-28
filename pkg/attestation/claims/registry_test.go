package claims

import (
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/registry.golden")

// renderIndex prints the loaded index layer by layer, so the golden shows
// what Lookup and ByLayer serve, not the raw file.
func renderIndex(r *registry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "version %d\n", r.Version())
	for _, layer := range layers {
		fmt.Fprintf(&b, "layer %s\n", layer)
		for _, c := range r.ByLayer(layer) {
			got, ok := r.Lookup(c.Name)
			if !ok {
				fmt.Fprintf(&b, "  %s NOT IN NAME INDEX\n", c.Name)
				continue
			}
			fmt.Fprintf(&b, "  %s type=%s classes=%v default=%s floor=%s mandatory=%t\n",
				got.Name, got.Type, got.Classes, got.Default, got.Floor, got.Mandatory)
		}
	}
	return b.String()
}

func TestRegistryGolden(t *testing.T) {
	got := renderIndex(embedded)
	path := filepath.Join("testdata", "registry.golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (regenerate with -update): %v", err)
	}
	if got != string(want) {
		t.Fatalf("registry index differs from %s (regenerate with -update):\ngot:\n%s\nwant:\n%s", path, got, want)
	}
}

// The os layer's claims are the IMA list's: the measurements, measured when
// a verified quote anchors the list and declared otherwise, and the folders
// the signed reference values excuse, which only a signed document states.
// Both show which programs a machine ran, so none is wider than party.
func TestRegistry_OSLayerClaims(t *testing.T) {
	var names []string
	for _, c := range ByLayer(LayerOS) {
		names = append(names, c.Name)
		if c.Default != LevelParty || c.Floor != LevelParty {
			t.Fatalf("%s default %s floor %s, want party", c.Name, c.Default, c.Floor)
		}
	}
	if !slices.Equal(names, []string{"ima_measurements", "ima_policy_exceptions"}) {
		t.Fatalf("ByLayer(os) = %v, want [ima_measurements ima_policy_exceptions]", names)
	}
	for _, class := range []Class{ClassMeasured, ClassDeclared} {
		if err := Check("ima_measurements", class); err != nil {
			t.Fatalf("Check(ima_measurements, %s) = %v", class, err)
		}
	}
	if err := Check("ima_measurements", ClassVerified); !errors.Is(err, ErrClassNotAllowed) {
		t.Fatalf("Check(ima_measurements, verified) = %v, want ErrClassNotAllowed", err)
	}
	if err := Check("ima_policy_exceptions", ClassEndorsed); err != nil {
		t.Fatalf("Check(ima_policy_exceptions, endorsed) = %v", err)
	}
	if err := Check("ima_policy_exceptions", ClassDeclared); !errors.Is(err, ErrClassNotAllowed) {
		t.Fatalf("Check(ima_policy_exceptions, declared) = %v, want ErrClassNotAllowed", err)
	}
}

// TestRegistry_ModuleValidationClasses pins the classes of a module
// validation claim: its tie to the certificate is measured or endorsed, and
// neither the appraiser's word nor an assertion stands in for one.
func TestRegistry_ModuleValidationClasses(t *testing.T) {
	c, ok := Lookup("module.validation")
	if !ok {
		t.Fatal("module.validation is not registered")
	}
	if c.Layer != LayerProperties {
		t.Fatalf("module.validation layer %s, want properties", c.Layer)
	}
	for _, class := range []Class{ClassMeasured, ClassEndorsed} {
		if err := Check("module.validation", class); err != nil {
			t.Fatalf("Check(module.validation, %s) = %v", class, err)
		}
	}
	for _, class := range []Class{ClassVerified, ClassDeclared} {
		if err := Check("module.validation", class); !errors.Is(err, ErrClassNotAllowed) {
			t.Fatalf("Check(module.validation, %s) = %v, want ErrClassNotAllowed", class, err)
		}
	}
}

// TestPlacementClaimsEndorsedOnly: only the cloud provider that signed an
// instance's identity document vouches for where the instance runs. No
// measuring root records it, the appraiser does not establish it, and the
// instance's own word for it is no claim, so every other class is refused.
func TestPlacementClaimsEndorsedOnly(t *testing.T) {
	for _, name := range []string{"infrastructure_provider", "region", "zone", "instance_family"} {
		t.Run(name, func(t *testing.T) {
			c, ok := Lookup(name)
			if !ok {
				t.Fatalf("%s is not registered", name)
			}
			if c.Layer != LayerNode || c.Type != TypeString || c.Mandatory {
				t.Errorf("%s = %+v, want an optional string of the node layer", name, c)
			}
			if err := Check(name, ClassEndorsed); err != nil {
				t.Errorf("Check(%s, endorsed) = %v, want nil", name, err)
			}
			for _, class := range []Class{ClassMeasured, ClassVerified, ClassDeclared} {
				if err := Check(name, class); !errors.Is(err, ErrClassNotAllowed) {
					t.Errorf("Check(%s, %s) = %v, want ErrClassNotAllowed", name, class, err)
				}
			}
		})
	}
}

// TestVMLayerServed loads a registry carrying a vm-layer claim and requires
// ByLayer(LayerVM) to return it: the vm layer sits between node and unit in
// the layer order, and a claim registered there must be served from it.
func TestVMLayerServed(t *testing.T) {
	i := slices.Index(layers, LayerVM)
	if i < 1 || layers[i-1] != LayerNode || layers[i+1] != LayerUnit {
		t.Fatalf("layer order %v: vm must sit between node and unit", layers)
	}
	r, err := load(registryWith(claimJSON("vm_probe", "string", "vm", `["measured"]`, "member", "public")))
	if err != nil {
		t.Fatalf("load with a vm claim: %v", err)
	}
	got := r.ByLayer(LayerVM)
	if len(got) != 1 || got[0].Name != "vm_probe" {
		t.Fatalf("ByLayer(vm) = %v, want [vm_probe]", got)
	}
	if len(r.ByLayer(LayerNode)) != 0 {
		t.Fatalf("ByLayer(node) = %v, want none", r.ByLayer(LayerNode))
	}
}

func TestClassNotAllowedRefused(t *testing.T) {
	c, ok := Lookup("pcrs")
	if !ok {
		t.Fatal("pcrs is not registered")
	}
	if c.Allows(ClassDeclared) {
		t.Fatal("pcrs allows the declared class")
	}
	err := Check("pcrs", ClassDeclared)
	if !errors.Is(err, ErrClassNotAllowed) {
		t.Fatalf("Check(pcrs, declared) = %v, want ErrClassNotAllowed", err)
	}
	var ce *ClaimError
	if !errors.As(err, &ce) || ce.Name != "pcrs" {
		t.Fatalf("Check(pcrs, declared) = %v, want a ClaimError naming pcrs", err)
	}
	if err := Check("pcrs", ClassMeasured); err != nil {
		t.Fatalf("Check(pcrs, measured) = %v, want nil", err)
	}
}

// TestCheck_RefusesUnregisteredNameAsDeclared: a name the registry does not
// know is not a claim in any class. A declared value outside the registry is
// a signed declaration, never a claim Check passes.
func TestCheck_RefusesUnregisteredNameAsDeclared(t *testing.T) {
	const name = "vendor_note"
	if _, ok := Lookup(name); ok {
		t.Fatalf("%s is registered", name)
	}
	err := Check(name, ClassDeclared)
	if !errors.Is(err, ErrUnregistered) {
		t.Fatalf("Check(%s, declared) = %v, want ErrUnregistered", name, err)
	}
	var ce *ClaimError
	if !errors.As(err, &ce) || ce.Name != name {
		t.Fatalf("Check(%s, declared) = %v, want a ClaimError naming it", name, err)
	}
	for _, class := range []Class{ClassMeasured, ClassVerified, ClassEndorsed} {
		if err := Check(name, class); !errors.Is(err, ErrUnregistered) {
			t.Fatalf("Check(%s, %s) = %v, want ErrUnregistered", name, class, err)
		}
	}
	if err := Check(name, Class("guessed")); !errors.Is(err, ErrUnknownClass) {
		t.Fatalf("Check(%s, guessed) = %v, want ErrUnknownClass", name, err)
	}
	if err := Check("", ClassDeclared); !errors.Is(err, ErrUnregistered) {
		t.Fatalf("Check(\"\", declared) = %v, want ErrUnregistered", err)
	}
}

// TestCheck_RefusesDeclaredNamespaceForEveryClass: a name under "declared."
// belongs to a signed declaration, so no class makes it a registry claim.
func TestCheck_RefusesDeclaredNamespaceForEveryClass(t *testing.T) {
	for _, name := range []string{"declared.", "declared.x", "declared.x/y"} {
		for _, class := range classes {
			err := Check(name, class)
			if !errors.Is(err, ErrUnregistered) {
				t.Errorf("Check(%s, %s) = %v, want ErrUnregistered", name, class, err)
				continue
			}
			if !strings.Contains(err.Error(), "reserved") {
				t.Errorf("Check(%s, %s) = %v, want the error to say the name is reserved", name, class, err)
			}
		}
	}
}

// TestLoad_RefusesDeclaredNamespaceName: a registry document cannot register
// a name under "declared.", whatever class it allows. A name that only starts
// with the word is not under it.
func TestLoad_RefusesDeclaredNamespaceName(t *testing.T) {
	for _, name := range []string{"declared.", "declared.x", "declared.x/y"} {
		for _, class := range classes {
			r, err := load(registryWith(claimJSON(name, "string", "vm", fmt.Sprintf("[%q]", class), "customer", "member")))
			if !errors.Is(err, ErrInvalidRegistry) {
				t.Errorf("load(%s, %s) = %v, want ErrInvalidRegistry", name, class, err)
				continue
			}
			var ce *ClaimError
			if !errors.As(err, &ce) || ce.Name != name {
				t.Errorf("load(%s, %s) = %v, want a ClaimError naming it", name, class, err)
			}
			if r != nil {
				t.Errorf("load(%s, %s) returned a registry with its error", name, class)
			}
		}
	}
	if _, err := load(registryWith(claimJSON("declared_by", "string", "vm", `["declared"]`, "customer", "member"))); err != nil {
		t.Errorf("load(declared_by) = %v, want nil", err)
	}
}

// TestEmbeddedRegistry_NoDeclaredNamespaceName: the shipped registry holds no
// name under "declared.".
func TestEmbeddedRegistry_NoDeclaredNamespaceName(t *testing.T) {
	if len(embedded.claims) == 0 {
		t.Fatal("the embedded registry holds no claim")
	}
	for _, c := range embedded.claims {
		if strings.HasPrefix(c.Name, "declared.") {
			t.Errorf("the embedded registry registers %s", c.Name)
		}
	}
}

// TestRequestedBaselineNameIsDeclared: reference_values is the baseline name
// the requester asked for. The appraiser copies it into the result before it
// looks the baseline up, so it is present even when no record was found and
// no signer vouched for it: only the requester substantiates it. The manifest
// identity and signer are set only from a verified signed manifest.
func TestRequestedBaselineNameIsDeclared(t *testing.T) {
	if err := Check("reference_values", ClassEndorsed); !errors.Is(err, ErrClassNotAllowed) {
		t.Fatalf("Check(reference_values, endorsed) = %v, want ErrClassNotAllowed", err)
	}
	if err := Check("reference_values", ClassDeclared); err != nil {
		t.Fatalf("Check(reference_values, declared) = %v, want nil", err)
	}
	for _, name := range []string{"manifest_id", "signer"} {
		if err := Check(name, ClassEndorsed); err != nil {
			t.Fatalf("Check(%s, endorsed) = %v, want nil", name, err)
		}
		if err := Check(name, ClassDeclared); !errors.Is(err, ErrClassNotAllowed) {
			t.Fatalf("Check(%s, declared) = %v, want ErrClassNotAllowed", name, err)
		}
	}
}

// TestNonceIsVerifiedChallenge: the nonce is qualifying data the verifier
// issued, not a value a measuring root recorded. The appraiser checks that
// the signed quote carries it, so a successful freshness check reports it as
// verified; measured provenance would mislabel the challenge.
func TestNonceIsVerifiedChallenge(t *testing.T) {
	if err := Check("nonce", ClassVerified); err != nil {
		t.Fatalf("Check(nonce, verified) = %v, want nil", err)
	}
	for _, class := range []Class{ClassMeasured, ClassEndorsed, ClassDeclared} {
		if err := Check("nonce", class); !errors.Is(err, ErrClassNotAllowed) {
			t.Fatalf("Check(nonce, %s) = %v, want ErrClassNotAllowed", class, err)
		}
	}
}

// TestEmbeddedRegistryNotReplaceable: nothing the package hands out may
// replace the registry the package-level Check uses, so the exported
// functions are exactly the read-only accessors, which return copies.
func TestEmbeddedRegistryNotReplaceable(t *testing.T) {
	fset := token.NewFileSet()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var funcs []string
	for _, file := range names {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() {
				continue
			}
			name := fn.Name.Name
			if fn.Recv != nil {
				recv := fn.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				id := recv.(*ast.Ident)
				if !id.IsExported() {
					continue
				}
				name = id.Name + "." + name
			}
			funcs = append(funcs, name)
		}
	}
	slices.Sort(funcs)
	// RootClass.AtLeast, RootClass.Valid, ValidHostClass and
	// ValidVTPMBoundary (rootclass.go) only judge names.
	want := []string{"ByLayer", "Check", "Claim.Allows", "ClaimError.Error", "ClaimError.Unwrap", "Lookup",
		"RootClass.AtLeast", "RootClass.Valid", "ValidHostClass", "ValidVTPMBoundary"}
	if !slices.Equal(funcs, want) {
		t.Fatalf("exported functions %v, want %v: none may hand out the embedded registry", funcs, want)
	}
	if err := Check("pcrs", ClassDeclared); !errors.Is(err, ErrClassNotAllowed) {
		t.Fatalf("Check(pcrs, declared) = %v, want ErrClassNotAllowed", err)
	}
}

func TestByLayerAndLookupAgree(t *testing.T) {
	n := 0
	for _, layer := range layers {
		for _, c := range ByLayer(layer) {
			if c.Layer != layer {
				t.Fatalf("ByLayer(%s) returned %s of layer %s", layer, c.Name, c.Layer)
			}
			n++
		}
	}
	if n != len(embedded.claims) {
		t.Fatalf("layers index %d claims, registry holds %d", n, len(embedded.claims))
	}
	c, _ := Lookup("pcrs")
	c.Classes[0] = ClassDeclared
	if again, _ := Lookup("pcrs"); again.Allows(ClassDeclared) {
		t.Fatal("a caller's edit to a returned claim reached the registry")
	}
	// ByLayer must hand out deep copies too: an edit to the classes of a
	// claim it returned must not change what Check allows.
	mutated := false
	for _, c := range ByLayer(LayerFirmware) {
		if c.Name == "pcrs" {
			for i := range c.Classes {
				c.Classes[i] = ClassDeclared
			}
			mutated = true
		}
	}
	if !mutated {
		t.Fatal("ByLayer(firmware) does not return pcrs")
	}
	if err := Check("pcrs", ClassDeclared); !errors.Is(err, ErrClassNotAllowed) {
		t.Fatalf("after editing a ByLayer copy, Check(pcrs, declared) = %v, want ErrClassNotAllowed", err)
	}
	if again, _ := Lookup("pcrs"); again.Allows(ClassDeclared) {
		t.Fatal("a caller's edit to a claim from ByLayer reached the registry")
	}
}

// TestSecurityEventsDeviceFirmwareLayer: the security-event record is
// written by the HSM's tamper-response firmware and read from the device, so
// it is device firmware evidence. A consumer collecting the firmware layer
// must get it, and the OS layer must not present it as host evidence.
func TestSecurityEventsDeviceFirmwareLayer(t *testing.T) {
	has := func(layer Layer) bool {
		return slices.ContainsFunc(ByLayer(layer), func(c Claim) bool { return c.Name == "security_events" })
	}
	if !has(LayerFirmware) {
		t.Fatalf("ByLayer(firmware) = %v, want security_events among them", ByLayer(LayerFirmware))
	}
	for _, layer := range layers {
		if layer != LayerFirmware && has(layer) {
			t.Fatalf("ByLayer(%s) serves security_events", layer)
		}
	}
}

const layersJSON = `["hardware","firmware","boot","os","node","vm","unit","application","properties","declarations"]`

func registryWith(claims ...string) []byte {
	return []byte(`{"version":1,"layers":` + layersJSON + `,"claims":[` + strings.Join(claims, ",") + `]}`)
}

func claimJSON(name, typ, layer, classes, def, floor string) string {
	return fmt.Sprintf(`{"name":%q,"type":%q,"layer":%q,"classes":%s,"default":%q,"floor":%q,"mandatory":false}`,
		name, typ, layer, classes, def, floor)
}

func TestLoadRefusals(t *testing.T) {
	good := claimJSON("a", "string", "vm", `["declared"]`, "customer", "member")
	if _, err := load(registryWith(good)); err != nil {
		t.Fatalf("load(good) = %v", err)
	}
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"duplicate name", registryWith(good, claimJSON("a", "int", "unit", `["measured"]`, "party", "party")), ErrDuplicateClaim},
		{"unknown layer", registryWith(claimJSON("a", "string", "cloud", `["declared"]`, "customer", "member")), ErrUnknownLayer},
		{"unknown class", registryWith(claimJSON("a", "string", "vm", `["trusted"]`, "customer", "member")), ErrUnknownClass},
		{"unknown default level", registryWith(claimJSON("a", "string", "vm", `["declared"]`, "secret", "member")), ErrUnknownLevel},
		{"unknown floor level", registryWith(claimJSON("a", "string", "vm", `["declared"]`, "customer", "world")), ErrUnknownLevel},
		{"unknown type", registryWith(claimJSON("a", "float", "vm", `["declared"]`, "customer", "member")), ErrUnknownType},
		{"floor above default", registryWith(claimJSON("a", "string", "vm", `["declared"]`, "member", "party")), ErrFloorAboveDefault},
		{"layer list differs", []byte(`{"version":1,"layers":["hardware"],"claims":[]}`), ErrUnknownLayer},
		{"no version", []byte(`{"layers":` + layersJSON + `,"claims":[]}`), ErrInvalidRegistry},
		{"unknown field", []byte(`{"version":1,"layers":` + layersJSON + `,"claims":[],"extra":1}`), ErrInvalidRegistry},
		{"no classes", registryWith(claimJSON("a", "string", "vm", `[]`, "customer", "member")), ErrInvalidRegistry},
		{"empty name", registryWith(claimJSON("", "string", "vm", `["declared"]`, "customer", "member")), ErrInvalidRegistry},
		{"trailing data", append(registryWith(good), []byte(`{}`)...), ErrInvalidRegistry},
		{"no claims", []byte(`{"version":1,"layers":` + layersJSON + `}`), ErrInvalidRegistry},
		{"null claims", []byte(`{"version":1,"layers":` + layersJSON + `,"claims":null}`), ErrInvalidRegistry},
		{"claim classes twice", registryWith(`{"name":"pcrs","type":"string","layer":"vm","classes":["measured"],"classes":["declared"],"default":"customer","floor":"member","mandatory":false}`), ErrInvalidRegistry},
		{"claim classes twice by case", registryWith(`{"name":"pcrs","type":"string","layer":"vm","classes":["measured"],"Classes":["declared"],"default":"customer","floor":"member","mandatory":false}`), ErrInvalidRegistry},
		{"mandatory omitted", registryWith(`{"name":"a","type":"string","layer":"vm","classes":["declared"],"default":"customer","floor":"member"}`), ErrInvalidRegistry},
		{"mandatory null", registryWith(`{"name":"a","type":"string","layer":"vm","classes":["declared"],"default":"customer","floor":"member","mandatory":null}`), ErrInvalidRegistry},
		{"mandatory a string", registryWith(`{"name":"a","type":"string","layer":"vm","classes":["declared"],"default":"customer","floor":"member","mandatory":"true"}`), ErrInvalidRegistry},
		{"claims twice", []byte(`{"version":1,"layers":` + layersJSON + `,"claims":[` + good + `],"claims":[` + good + `]}`), ErrInvalidRegistry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := load(tt.data)
			if !errors.Is(err, tt.want) {
				t.Fatalf("load = %v, want %v", err, tt.want)
			}
			if r != nil {
				t.Fatal("load returned a registry with its error")
			}
		})
	}
}

// TestMandatoryExplicitValues: an explicit true or false is kept as given.
func TestMandatoryExplicitValues(t *testing.T) {
	r, err := load(registryWith(
		`{"name":"req","type":"string","layer":"vm","classes":["declared"],"default":"customer","floor":"member","mandatory":true}`,
		`{"name":"opt","type":"string","layer":"vm","classes":["declared"],"default":"customer","floor":"member","mandatory":false}`))
	if err != nil {
		t.Fatalf("load = %v", err)
	}
	if c, _ := r.Lookup("req"); !c.Mandatory {
		t.Fatal("req: mandatory true read as optional")
	}
	if c, _ := r.Lookup("opt"); c.Mandatory {
		t.Fatal("opt: mandatory false read as required")
	}
}
