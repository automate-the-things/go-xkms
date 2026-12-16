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
