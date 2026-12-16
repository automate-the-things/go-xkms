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
| 2 | Shares held by named share holders | done (in-process) | `CustodyRule.Holders`, `Share.Holder`; holder share storage/transport TODO |
| 3 | Under the deployment's custody rule (threshold and holders configured) | partial | `CustodyRule` + `TestCustodyRuleValidate`; deployment config wiring TODO |
| 4 | Share refresh (same key, new shares, same holders) | done | `Authority.Refresh`; `TestRefreshReplacesShares` |
| 5 | Resharing on membership change | done (library) | `Authority.Reshare` (remove and add holders, raise or lower threshold, same group key): `TestReshareAddsHoldersAndLowersThreshold`, `TestReshareRemovedHolderSignsNothing`; whole keys: `WholeKeyAuthority.Reshare` |
| 6 | Every ceremony recorded in the transparency log | partial | every ceremony appends to `CeremonyLog`, fail closed (`TestCeremonyLogFailureDiscardsOutput`); adapter to the transparency-log row's log TODO |
| 7 | In every suite go-frost supports | done (signing) | `TestSignEverySuite`, `TestReshareRemovedHolderSignsNothing` over `threshold.Suites`; X.509 only Ed25519 (no OID for the others) |
| 8 | A quorum of whole keys for suites with no threshold scheme | done (library) | `WholeKeyAuthority` (RSA and ECDSA CA key kept whole; signs only the bytes a quorum of holders approved; reshare starts a new epoch): `wholekey_test.go` |
| 9 | Acceptance: a certificate issues with a quorum and not with one fewer | done (library) | `TestIssueCertificateQuorum`, `TestSignEverySuite` |
| 10 | Acceptance: after resharing a removed holder's share signs nothing | done (library) | `TestReshareRemovedHolderSignsNothing` (refused, and cryptographically fails) |
| 11 | Acceptance: each ceremony is logged | done (library) | `TestKeygenIsLogged`, ceremony records asserted in every test |
| 12 | `make integration-test-threshold-ca` passes | done | `test/integration/threshold-ca`: quorum issuance chains with x509 and one fewer is refused, reshare retires a removed holder, refresh, log failure issues nothing, ceremony order logged; every go-frost suite and RSA/ECDSA whole keys |

## Open

- Item 6 waits on the transparency-log row (`docs/SPEC.md`, in progress):
  go-xkms has no log to append to until go-qrdb's `pkg/vlog` (go-qrdb #722)
  is released and that row's append verb lands. Then a `CeremonyLog` adapter
  appends each `Record`, fail closed as today.
- Items 2 and 3 need a decision before code: how named holders hand their
  shares to a ceremony (store, transport, holder authentication) and where the
  deployment configures its custody rule, and how `TrustedCA` issuance routes
  through `threshold.Authority`. No row or ruling names that surface yet.