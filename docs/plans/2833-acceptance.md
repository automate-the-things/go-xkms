# Row threshold-ca (#2833): acceptance

Source: `docs/SPEC.md:160` (row `threshold-ca`, status planned). Issue #2833
could not be read from the lane (no forge credentials); the row text was
added by #2836, whose message names the issue and adds no checklist, so the
items below are the row's clauses.

Row text: CA issuance by a quorum of key shares held by named share holders
under the deployment's custody rule, with share refresh and resharing on
membership change, every ceremony recorded in the transparency log; in every
suite go-frost supports, and a quorum of whole keys for suites with no
threshold scheme. Acceptance: a certificate issues with a quorum and not with
one fewer; after resharing a removed holder's share signs nothing; each
ceremony is logged.

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | CA issuance (certificate signing) by a quorum of key shares | done (library) | `threshold.Authority.IssueCertificate`; `TestIssueCertificateQuorum` |
| 2 | Shares held by named share holders | done (in-process) | `CustodyRule.Holders`, `Share.Holder`; storage and transport to the holders: slices 1 to 4 of [2833.md](2833.md) |
| 3 | Under the deployment's custody rule (threshold and holders configured) | partial | `CustodyRule` + `TestCustodyRuleValidate`; the CA's definition carries the rule: slice 6 of [2833.md](2833.md) |
| 4 | Share refresh (same key, new shares, same holders) | done | `Authority.Refresh`; `TestRefreshReplacesShares` |
| 5 | Resharing on membership change | done (library) | `Authority.Reshare` (remove and add holders, raise or lower threshold, same group key): `TestReshareAddsHoldersAndLowersThreshold`, `TestReshareRemovedHolderSignsNothing`; whole keys: `WholeKeyAuthority.Reshare` |
| 6 | Every ceremony recorded in the transparency log | done (library) | `NewTransparencyLog` appends each ceremony, and each certificate it issues, fail closed: `TestTransparencyLog_RecordsCeremonies`, `TestThresholdIssue_NotReturnedBeforeLogged`, `TestWholeKeyIssue_NotReturnedBeforeLogged` |
| 7 | In every suite go-frost supports | done (signing) | `TestSignEverySuite`, `TestReshareRemovedHolderSignsNothing` over `threshold.Suites`; X.509 only Ed25519 (no OID for the others) |
| 8 | A quorum of whole keys for suites with no threshold scheme | done (library) | `WholeKeyAuthority` (RSA and ECDSA CA key kept whole; signs only the bytes a quorum of holders approved; reshare starts a new epoch): `wholekey_test.go` |
| 9 | Acceptance: a certificate issues with a quorum and not with one fewer | done (library) | `TestIssueCertificateQuorum`, `TestSignEverySuite` |
| 10 | Acceptance: after resharing a removed holder's share signs nothing | done (library) | `TestReshareRemovedHolderSignsNothing` (refused, and cryptographically fails) |
| 11 | Acceptance: each ceremony is logged | done (library) | `TestKeygenIsLogged`, ceremony records asserted in every test |

## Open

- Items 2 and 3: how the holders keep and use their shares, where the rule is
  set and how a certificate is issued under it are planned in
  [2833.md](2833.md).