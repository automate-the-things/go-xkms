# Acceptance: anonymous-tokens (#2832)

Row: `anonymous-tokens` in `docs/SPEC.md`, status planned; every item below is met, so the
row is ready to flip to shipped (the lane's policy guard refuses an edit of
the protected `docs/SPEC.md`, so the flip waits for a lane or PR edit that
may touch it). Items 1-6 below are the row text, one per clause and per acceptance sentence; item 7 stands for
the issue's own checklist.

Main (d4d4ea932b) had no anonymous-token code: every item is met by
`pkg/anontoken`, added on this branch test first.

Pinned revision: Privacy Pass publicly verifiable token, token type 0x0002
(RFC 9578 section 6: blind RSA, 2048-bit modulus,
RSABSSA-SHA384-PSS-Deterministic, RFC 9474), with the RFC 9577 token and
challenge encodings. The issuer and client use cloudflare/circl `blindrsa`
(already a dependency) and are refused under FIPS 140 mode
(`pkg/anontoken/anontoken.go:233`). The verifier uses standard-library
RSASSA-PSS only.

| # | Item (row clause) | Status | Evidence |
|---|-------------------|--------|----------|
| 1 | Tokens follow a pinned Privacy Pass revision (blind signatures or VOPRF) | MET | `TokenTypeBlindRSA` `pkg/anontoken/anontoken.go:34`, key encoding `MarshalPublicKey` `:199`, `TokenKeyID` `:218`; tests `TestRFC9578Vector` `pkg/anontoken/anontoken_test.go:414` (RFC 9578 A.2 key, challenge, truncated key ID and token redeem), `TestPublicKeyEncoding` `:125`, `TestChallengeMarshal` `:94` |
| 2 | An issuer signs blinded token requests | MET | `Issuer.Issue` `pkg/anontoken/issuance.go:48` (refuses another type, another key ID, a blinded message outside [1, N)); tests `TestIssueAndRedeem` `anontoken_test.go:167`, `TestIssuerRefusesBadRequest` `:187`, `TestKeySizeRefused` `:147` |
| 3 | A client finalizes the blind signature into a token | MET | `Client.Request` `issuance.go:103`, `Pending.Finalize` `issuance.go:133`; test `TestIssueAndRedeem` `anontoken_test.go:167` |
| 4 | A verifier checks a token (wrong key, altered token, wrong challenge refused) | MET | `Verifier.Redeem` `pkg/anontoken/verifier.go:71`, `verifyAuthenticator` `issuance.go:152`; test `TestRedeemRefusesInvalidToken` `anontoken_test.go:220` (truncated, type, nonce, challenge, key ID, authenticator, other issuer) |
| 5 | The verifier checks double spending: a spent token is refused | MET | nonce spent after the authenticator verifies, `verifier.go:92`; atomic `MemorySpentStore.Spend` `verifier.go:31`; tests `TestSpentTokenRefused` `anontoken_test.go:261` (second redemption `ErrTokenSpent`, a forgery spends nothing, 16 concurrent redemptions: one succeeds), `TestRFC9578Vector` `:414` |
| 6 | The verifier learns nothing of the issuance: tokens from two issuances are indistinguishable to the verifier in the committed test | MET | `TestTokensFromTwoIssuancesIndistinguishable` `anontoken_test.go:312`: the non-random token fields are equal, no token value appears in either issuance transcript, and both the true and the swapped token-to-transcript pairings are explained by a valid blinding factor, even for a verifier holding the issuer key |
| 7 | Checklist items in issue #2832 | MET | the issue body (quoted in the slice brief) is the row text and its acceptance sentence, with no checklist of its own; its two acceptance clauses are items 5 and 6 |

Notes for the next slice (outside the row text, so not items):
`MemorySpentStore` is process-local, so a restarted verifier forgets the
nonces it spent; a persistent `SpentStore` and the issuer key in a key
backend would come with any service or SDK wiring the issue names.
