# The attestation manifest: open specification

This folder is the open specification of the attestation manifest. Everything
in it is under the Apache License 2.0 ([LICENSE](LICENSE)). The rest of this
repository keeps its own licences.

| Part | File | SPEC row that owns it |
|---|---|---|
| The profile: an EAT profile (RFC 9711), its identifier, encoding, head claims, layers and refusal rules | `profile.md` (#3500) | `attestation-manifest` |
| The claim list: each claim's name, type, layer, classes and disclosure levels | `registry.json` (#4508) | `attestation-results` |
| The filter language: grammar, evaluation rules, class floor | `filter.md` (#3505) | `manifest-policy` |
| The test samples: manifests, filters and bundles with the answer each must give | `samples/` (#4508, filled by #3500, #3505 and #3506) | the row of the part a sample tests |

A part is here once its issue lands. The programs of this repository read the
claim list from this folder, so there is one copy.

## Names

This project adds the names in the claim list. Anyone else publishes a claim
under a DNS name they control, as a signed declaration under
`declared.<schema>/` (SPEC row `manifest-declarations`), and needs nobody's
permission for it.

The rows are in [docs/SPEC.md](../../../docs/SPEC.md).
