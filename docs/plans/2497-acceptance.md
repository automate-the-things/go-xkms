# Row 2497 acceptance: console passwords, platform secrets, OIDC credentials and SSH screens

Row: `web-console` (docs/SPEC.md:150), "The Svelte console served by `xkmsd` at
`/ui/` and by the `xkms-console` desktop shell." Issue #2497 scopes the
Passwords, Platform secrets, OIDC credentials and SSH screens of that console.
Paths are relative to `web/app/` unless stated otherwise. Line numbers are
1-based and taken at this branch's head.

## Items

1. **Consistent page header on each screen.** MET.
   - Code: `src/views/PasswordsView.svelte:274`, `src/views/PlatformView.svelte:126`,
     `src/views/SshView.svelte:90` and `src/views/OidcCredentialsView.svelte:431` all render `<PageHeader>`.

2. **Loading, empty and error states that say what happened and what to do next.** MET.
   - Code: labelled `role="status"` loading states at `PasswordsView.svelte:285`, `PlatformView.svelte:133`,
     `SshView.svelte:97` and `OidcCredentialsView.svelte:438`. "Try again" errors at `PasswordsView.svelte:289`,
     `PlatformView.svelte:137`, `SshView.svelte:101` and `OidcCredentialsView.svelte:444`.
   - Tests: `test/passwords_view.test.ts:85,91,98,105`, `test/platform_view.test.ts:54,60,67,76`,
     `test/ssh_view.test.ts:47,53,60,69` and `test/oidc_credentials_view.test.ts:77,83,90,99`
     (loading, empty, error, success).

3. **Secret values hidden by default, revealed per item, never in the URL, page title or logs.** MET.
   - Code: per-item reveal at `PlatformView.svelte:168`. OIDC access tokens are fetched per item onto the
     clipboard only (`OidcCredentialsView.svelte:351`). No `console.*` call appears in the four views.
   - Tests: `test/passwords_view.test.ts:190` (URL and title asserted at :204-205);
     `test/platform_view.test.ts:121` (:132-133); `test/oidc_credentials_view.test.ts:154` (:163-164).
     Console spies on every level are set at `passwords_view.test.ts:60`, `platform_view.test.ts:48`
     and `oidc_credentials_view.test.ts:71`. `test/ssh_view.test.ts:69` shows that SSH lists public
     fields only and holds no secret value.

4. **Copy actions confirm what was copied.** MET. The test was added on this branch.
   - Code: `OidcCredentialsView.svelte` `copyToken` toasts `Access token of "<name>" copied.` The only copy
     of a secret on these screens is the OIDC access token.
   - Tests: `test/oidc_credentials_view.test.ts:168` checks that the confirmation names the credential and
     never carries the token. `:175` checks that a failed copy says why and confirms nothing.

5. **Delete and rotate keep a typed confirmation that names the object.** MET.
   - Code: `<TypedConfirm>` at `PasswordsView.svelte:418`, `PlatformView.svelte:200`, `SshView.svelte:171`
     and `OidcCredentialsView.svelte:574`. None of the four screens has a rotate action on main. Reseal
     (`PlatformView.svelte:172`) re-encrypts the secret in place and does not destroy it.
   - Tests: `test/passwords_view.test.ts:143,180`, `test/platform_view.test.ts:106`,
     `test/ssh_view.test.ts:104,118` and `test/oidc_credentials_view.test.ts:130,143`.

6. **Actions the role lacks are disabled with the reason (title and aria-describedby), and no call is made.** MET.
   - Code: `src/components/GatedButton.svelte:29-30` sets the title and aria-describedby when an action
     is not allowed. Each action in the four views goes through `<GatedButton>`, for example
     `PasswordsView.svelte:376`, `PlatformView.svelte:173`, `SshView.svelte:130` and
     `OidcCredentialsView.svelte:351`.
   - Tests: `test/passwords_view.test.ts:113,129`, `test/platform_view.test.ts:84` (it.each),
     `test/ssh_view.test.ts:78,90` and `test/oidc_credentials_view.test.ts:106` (it.each).

7. **Text and state colours meet WCAG AA in both themes.** MET after this branch. It was UNMET on main.
   - Gap on main: the OIDC credentials empty row used `text-base-content/60`, which measures 4.28:1 on
     porcelain in the light theme.
   - Fix: `OidcCredentialsView.svelte:382` now uses `/70`, which measures 5.93:1 (light) and 8.07:1 (dark)
     on base-100.
   - Tests: `test/secrets_contrast.test.ts` (new). It blends every `text-base-content/NN` used by the four
     views and the components they render over base-100, base-200 and base-300 in both themes, and
     asserts at least 4.5:1. It failed before the fix and passes after it.
     `test/theme_contrast.test.ts` already covers the verdigris, ochre and wax state-text tokens in both
     themes.

8. **Reduced motion respected.** MET.
   - Code: `src/app.css:102` (`prefers-reduced-motion: reduce`), plus `motion-reduce:animate-none` on
     each loading spinner (item 2 lines).

9. **Sentence case labels.** MET.
   - Code: the headers "Platform secrets" and "OIDC credentials" (`PlatformView.svelte:126`,
     `OidcCredentialsView.svelte:431`) and the actions "Add entry", "Store secret", "Generate key" and
     "Create credential" (`PasswordsView.svelte:277`, `PlatformView.svelte:128`, `SshView.svelte:92`,
     `OidcCredentialsView.svelte:433`).
   - Check: a scan of the four views for Title Case labels found none.

10. **Existing web SDK calls only; no backend change.** MET.
    - The row's changes are limited to `web/app/` and `.changelog/`, and no SDK, Go or API file changed.

11. **Vitest for each of the four screens: loading, empty, error, success, hidden-by-default values,
    role gating with no call, confirmation on destructive actions.** MET.
    - Tests: the lines in items 2, 3, 5 and 6, in `test/passwords_view.test.ts`,
      `test/platform_view.test.ts`, `test/ssh_view.test.ts` and `test/oidc_credentials_view.test.ts`.

12. **Playwright: open each screen, reveal one secret and run one action against the mock API.** MET.
    - Tests: `e2e/secrets-ssh.spec.ts:45` (Passwords: reveal one password, then delete),
      `:80` (Platform secrets: reveal one value, then delete), `:110` (SSH keys: list, then delete after
      the typed name) and `:142` (OIDC credentials: copy one token without showing it, then delete).
      SSH holds no secret value to reveal (item 3).

13. **Only web/app paths and one changelog entry change.** MET.
    - Product changes are confined to `web/app/`. The earlier slices' entry shipped in
      v0.67.0-alpha; this branch adds one new entry,
      `.changelog/unreleased/fixed-oidc-empty-contrast-2497.md`, for the item 7 contrast fix only. This file is the row's plan record under `docs/plans/`; docs/SPEC.md is untouched.

## Result

All items are MET. Item 7 was the only UNMET item on main, and this branch fixes it with a failing test
first, then the fix.
