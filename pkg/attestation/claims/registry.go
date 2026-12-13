package claims

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Class says how a claim's value is known.
type Class string

// The claim classes.
const (
	ClassMeasured Class = "measured"
	ClassVerified Class = "verified"
	ClassEndorsed Class = "endorsed"
	ClassDeclared Class = "declared"
)

// Layer is the part of the stack a claim describes.
type Layer string

// The claim layers, from the hardware up.
const (
	LayerHardware     Layer = "hardware"
	LayerFirmware     Layer = "firmware"
	LayerBoot         Layer = "boot"
	LayerOS           Layer = "os"
	LayerNode         Layer = "node"
	LayerVM           Layer = "vm"
	LayerUnit         Layer = "unit"
	LayerApplication  Layer = "application"
	LayerProperties   Layer = "properties"
	LayerDeclarations Layer = "declarations"
)

// Level is a disclosure audience, ordered from the widest to the narrowest.
type Level string

// The disclosure levels.
const (
	LevelPublic   Level = "public"
	LevelMember   Level = "member"
	LevelCustomer Level = "customer"
	LevelParty    Level = "party"
)

// Type is the value type of a claim.
type Type string

// The claim value types.
const (
	TypeString Type = "string"
	TypeInt    Type = "int"
	TypeBool   Type = "bool"
	TypeDigest Type = "digest"
	TypeBytes  Type = "bytes"
	TypeTime   Type = "time"
	// TypeIndexedDigest is a set of digests keyed by register index, such
	// as the PCR values a quote covers.
	TypeIndexedDigest Type = "indexed_digest"
)

var (
	classes = []Class{ClassMeasured, ClassVerified, ClassEndorsed, ClassDeclared}
	layers  = []Layer{LayerHardware, LayerFirmware, LayerBoot, LayerOS, LayerNode,
		LayerVM, LayerUnit, LayerApplication, LayerProperties, LayerDeclarations}
	levels = []Level{LevelPublic, LevelMember, LevelCustomer, LevelParty}
	types  = []Type{TypeString, TypeInt, TypeBool, TypeDigest, TypeBytes, TypeTime, TypeIndexedDigest}
)

// Classes returns every claim class.
func Classes() []Class { return slices.Clone(classes) }

// Layers returns every layer, from the hardware up.
func Layers() []Layer { return slices.Clone(layers) }

// Levels returns every disclosure level, from the widest to the narrowest.
func Levels() []Level { return slices.Clone(levels) }

// Types returns every claim value type.
func Types() []Type { return slices.Clone(types) }

// rank orders a level: a lower rank is a wider audience.
func (l Level) rank() int { return slices.Index(levels, l) }

// Errors returned by Check and by Load.
var (
	ErrUnregistered      = errors.New("claims: claim is not registered")
	ErrClassNotAllowed   = errors.New("claims: class not allowed for claim")
	ErrInvalidRegistry   = errors.New("claims: invalid registry")
	ErrDuplicateClaim    = errors.New("claims: duplicate claim name")
	ErrUnknownLayer      = errors.New("claims: unknown layer")
	ErrUnknownClass      = errors.New("claims: unknown class")
	ErrUnknownLevel      = errors.New("claims: unknown level")
	ErrUnknownType       = errors.New("claims: unknown type")
	ErrFloorAboveDefault = errors.New("claims: disclosure floor above default")
)

// ClaimError names the claim a Check or Load error is about.
type ClaimError struct {
	Name string
	Err  error
}

func (e *ClaimError) Error() string { return fmt.Sprintf("%v: %q", e.Err, e.Name) }

func (e *ClaimError) Unwrap() error { return e.Err }

// Claim is one registered claim.
type Claim struct {
	Name      string  `json:"name"`
	Type      Type    `json:"type"`
	Layer     Layer   `json:"layer"`
	Classes   []Class `json:"classes"`
	Default   Level   `json:"default"`
	Floor     Level   `json:"floor"`
	Mandatory bool    `json:"mandatory"`
}

// Allows reports whether class is one of the claim's allowed classes.
func (c Claim) Allows(class Class) bool { return slices.Contains(c.Classes, class) }

// Registry is a loaded claim registry, indexed by name and by layer.
type Registry struct {
	version int
	claims  []Claim
	byName  map[string]int
	byLayer map[Layer][]int
}

type registryFile struct {
	Version int      `json:"version"`
	Layers  []Layer  `json:"layers"`
	Claims  *[]Claim `json:"claims"`
}

// Load parses and validates a registry file. It refuses a missing version,
// a layer list that is not the known layers in order, a duplicate claim name,
// an unknown layer, class, level or type, and a floor above the default.
func Load(data []byte) (*Registry, error) {
	if err := rejectDuplicateKeys(json.NewDecoder(bytes.NewReader(data))); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRegistry, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f registryFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRegistry, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data", ErrInvalidRegistry)
	}
	if f.Version < 1 {
		return nil, fmt.Errorf("%w: version %d", ErrInvalidRegistry, f.Version)
	}
	if !slices.Equal(f.Layers, layers) {
		return nil, fmt.Errorf("%w: layers %v, want %v", ErrUnknownLayer, f.Layers, layers)
	}
	if f.Claims == nil {
		return nil, fmt.Errorf("%w: no claims array", ErrInvalidRegistry)
	}
	list := *f.Claims
	r := &Registry{
		version: f.Version,
		claims:  make([]Claim, 0, len(list)),
		byName:  make(map[string]int, len(list)),
		byLayer: make(map[Layer][]int),
	}
	for _, c := range list {
		if err := validate(c); err != nil {
			return nil, &ClaimError{Name: c.Name, Err: err}
		}
		if _, dup := r.byName[c.Name]; dup {
			return nil, &ClaimError{Name: c.Name, Err: ErrDuplicateClaim}
		}
		c.Classes = slices.Clone(c.Classes)
		r.byName[c.Name] = len(r.claims)
		r.byLayer[c.Layer] = append(r.byLayer[c.Layer], len(r.claims))
		r.claims = append(r.claims, c)
	}
	return r, nil
}

// rejectDuplicateKeys walks one JSON value and refuses an object that names
// a member twice. encoding/json keeps the last of repeated members and
// matches member names case-insensitively, so a repeated key, in any letter
// case, would silently replace what came before it.
func rejectDuplicateKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := tok.(string)
			folded := strings.ToLower(strings.ToUpper(key))
			if seen[folded] {
				return fmt.Errorf("member %q given twice", key)
			}
			seen[folded] = true
			if err := rejectDuplicateKeys(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := rejectDuplicateKeys(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token()
	return err
}

func validate(c Claim) error {
	if c.Name == "" {
		return fmt.Errorf("%w: empty claim name", ErrInvalidRegistry)
	}
	if !slices.Contains(types, c.Type) {
		return fmt.Errorf("%w %q", ErrUnknownType, c.Type)
	}
	if !slices.Contains(layers, c.Layer) {
		return fmt.Errorf("%w %q", ErrUnknownLayer, c.Layer)
	}
	if len(c.Classes) == 0 {
		return fmt.Errorf("%w: no classes", ErrInvalidRegistry)
	}
	for i, class := range c.Classes {
		if !slices.Contains(classes, class) {
			return fmt.Errorf("%w %q", ErrUnknownClass, class)
		}
		if slices.Contains(c.Classes[:i], class) {
			return fmt.Errorf("%w: class %q twice", ErrInvalidRegistry, class)
		}
	}
	for _, l := range []Level{c.Default, c.Floor} {
		if !slices.Contains(levels, l) {
			return fmt.Errorf("%w %q", ErrUnknownLevel, l)
		}
	}
	// rank is meaningful only because the loop above refused unknown levels.
	if c.Floor.rank() > c.Default.rank() {
		return fmt.Errorf("%w: floor %q, default %q", ErrFloorAboveDefault, c.Floor, c.Default)
	}
	return nil
}

// Version is the registry file's version.
func (r *Registry) Version() int { return r.version }

// Lookup returns the claim registered under name.
func (r *Registry) Lookup(name string) (Claim, bool) {
	i, ok := r.byName[name]
	if !ok {
		return Claim{}, false
	}
	return r.claim(i), true
}

// ByLayer returns the claims of a layer, in registry order.
func (r *Registry) ByLayer(layer Layer) []Claim {
	idx := r.byLayer[layer]
	out := make([]Claim, 0, len(idx))
	for _, i := range idx {
		out = append(out, r.claim(i))
	}
	return out
}

// Check accepts a claim named name carrying class. A registered claim must
// list the class among its allowed classes (else ErrClassNotAllowed); an
// unregistered name is accepted only with ClassDeclared (else
// ErrUnregistered). An unknown class is refused with ErrUnknownClass.
func (r *Registry) Check(name string, class Class) error {
	if !slices.Contains(classes, class) {
		return &ClaimError{Name: name, Err: fmt.Errorf("%w %q", ErrUnknownClass, class)}
	}
	if name == "" {
		return &ClaimError{Name: name, Err: fmt.Errorf("%w: empty claim name", ErrUnregistered)}
	}
	c, ok := r.Lookup(name)
	if !ok {
		if class == ClassDeclared {
			return nil
		}
		return &ClaimError{Name: name, Err: ErrUnregistered}
	}
	if !c.Allows(class) {
		return &ClaimError{Name: name, Err: fmt.Errorf("%w: %q", ErrClassNotAllowed, class)}
	}
	return nil
}

func (r *Registry) claim(i int) Claim {
	c := r.claims[i]
	c.Classes = slices.Clone(c.Classes)
	return c
}

//go:embed registry.json
var registryJSON []byte

var embedded = mustLoad(registryJSON)

func mustLoad(data []byte) *Registry {
	r, err := Load(data)
	if err != nil {
		panic(err)
	}
	return r
}

// Default returns the embedded registry.
func Default() *Registry { return embedded }

// Lookup returns the claim the embedded registry registers under name.
func Lookup(name string) (Claim, bool) { return embedded.Lookup(name) }

// ByLayer returns the embedded registry's claims of a layer.
func ByLayer(layer Layer) []Claim { return embedded.ByLayer(layer) }

// Check applies Registry.Check with the embedded registry.
func Check(name string, class Class) error { return embedded.Check(name, class) }
