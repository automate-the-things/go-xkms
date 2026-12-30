// Package claims is the attestation claim registry: the one list of claim
// names that evidence, appraisal results and manifests may carry, with the
// type, layer, allowed classes and disclosure levels of each. It is the
// claim registry SPEC row attestation-results (#2820) builds on; the
// contract is described in docs/attestation-verifier/architecture.md.
//
// The registry is data. It lives in registry.json, embedded in the binary and
// versioned by its top-level "version" field, and is loaded once into the
// typed [Claim], [Class], [Layer], [Level] and [Type] values. A registry
// that has no claims array, repeats a JSON member, names a claim twice,
// names a claim under the reserved prefix "declared.", names an unknown layer, class, level or type, leaves a claim's mandatory
// member out or null, or sets a claim's disclosure floor above its default
// is refused at load. The loaded registry is not
// exported: [Lookup], [ByLayer] and [Check] read it and hand out copies.
//
// Classes say how a claim is known: measured (recorded by a measuring root),
// verified (checked by the appraiser), endorsed (vouched for by a signer such
// as a manufacturer or a reference value provider) or declared (asserted by
// whoever supplied it, such as the attester or the requester, and checked by
// nobody). Levels order the audiences a claim is disclosed to,
// from the widest to the narrowest: public, member, customer, party. The
// default is the level a claim is disclosed at unless policy says otherwise;
// the floor is the widest level policy may open it to, so the floor never
// sits above (narrower than) the default.
//
// [Check] is the gate other packages call: a claim must be registered and
// carry one of its allowed classes. A name the registry does not know is
// refused in every class, declared included. The prefix "declared." is
// reserved for signed declarations, which are never registry claims, so
// [Check] refuses a name under it for every class.
package claims
