- **A patch release that removes or changes exported Go API is refused.** The
  release check saw only added names: `scripts/exportsurface` recorded names
  without their declarations, and `scripts/release-alpha.sh` read only its `+`
  lines, so a patch could drop a function or change its signature and break a
  consumer who took it. `exportsurface` now records each exported name with its
  declaration in a stable written form (signatures, field types, the kind and
  underlying type of a type, interface method sets, type parameters, variable
  types, constant types and values) and prints
  `~ <module>:<pkg>.<name>: <old form> -> <new form>` for each one that differs;
  parameter names, comments, formatting and a move within the package do not
  count. `release-alpha.sh` refuses a patch with any added, removed or changed
  name and lists them. A minor release is not compared, as before. The tool
  stays a source reader without type resolution;
  `docs/release-engineering/engineering.md` lists what it cannot see. Covered by
  `scripts/exportsurface/main_test.go`, `test/scripts/release-alpha.test.sh` and
  `TestCompatibilityDoc_GoAPIGuard`. Refs #3076
