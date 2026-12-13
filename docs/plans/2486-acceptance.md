# Row web-console, issue #2486: acceptance against main

Row: `docs/SPEC.md:150`, `web-console`, status shipped: "The Svelte console
served by `xkmsd` at `/ui/` and by the `xkms-console` desktop shell." The row
is shared by several issues; #2486 is its key detail, FROST import and image
signing keys slice.

Source of the items. Items 1 to 20 were first reconstructed from the row
text and the merged slice #2726 (`e3df85d91`), because an earlier lane could
not read the issue. The issue body is now in the lane brief; its scope adds
HMAC, rewrap, data keys and batch to Operations, and Import (incl. FROST),
Random and hash tools, Key safety and Sign server to the Keys place. Items 21
to 27 check those against `row/2486-console-key-tabs`. The issue asks for no
backend change and for web/app paths only.

Paths: `KD` = `web/app/src/components/KeyDetail.svelte`,
`KT` = `web/app/src/lib/keyDetailTabs.ts`,
`T-KDT` = `web/app/test/key_detail_tabs.test.ts`,
`T-KV` = `web/app/test/view1_keys.test.ts`,
`T-FI` = `web/app/test/view3_frost_import.test.ts`,
`T-SK` = `web/app/test/view_signing_keys.test.ts`,
`E2E` = `web/app/e2e/key-detail.spec.ts`. Line numbers are 1-based at
`641922fa2`.

## Items

1. **Key detail is grouped into seven tabs, in order: Overview, Versions,
   Policy, Operations, Public key, Activity, Lifecycle.** MET.
   Code: `KT:16` (`KeyTab`), `KT:28` (`KEY_TABS`), `KD:289` (tab list),
   `KD:302` (tab panel). Test: `T-KDT:85`, `T-KDT:91`; `E2E:81`.
2. **Overview shows the key's algorithm, type, backend and version, and, for a
   role that may list keys, the current version's state and the first
   version's created time from the key versions API.** MET.
   Code: `KD:303`, `KD:88` (`currentVersion`), `KD:89` (`firstCreated`),
   `KD:92` (`stateLabel`). Test: `T-KDT:110`, `T-KDT:121`.
3. **Versions lists the key's versions.** MET.
   Code: `KD:315`. Test: `T-KDT:131`.
4. **Policy shows the role's key access, rotation, and where the TPM key
   policy lives.** MET.
   Code: `KD:341`, `KD:344` (Access), `KD:359` (Rotation), `KD:371` (TPM key
   policy, link to `#/tpm/policies`). Test: `T-KDT:300`, `T-KDT:161`
   (rotate on Policy).
5. **Operations holds sign, verify, encrypt, decrypt, wrap, derive, transfer
   and attestation.** MET.
   Code: `KT:70` (`KEY_OPERATIONS`), `KD:397`. Test: `T-KDT:150`;
   `web/app/test/comp_keydetail.test.ts:121` (sign), `:150` (verify),
   `:189` (attestation), `:263` (transfer).
6. **Public key shows the PEM; a symmetric key has no Public key tab.** MET.
   Code: `KD:335`, `KD:337`, `KT:44` (`isSymmetric`), `KT:49`
   (`visibleKeyTabs`). Test: `T-KDT:142`, `T-KDT:97`.
7. **Activity lists the key's version history.** MET.
   Code: `KD:107` (`activity`), `KD:378`. Test: `T-KDT:311`.
8. **Lifecycle holds delete.** MET.
   Code: `KD:391`. Test: `T-KDT:161`;
   `web/app/test/comp_keydetail.test.ts:239` (delete failure).
9. **An operation the key's type, its state or the role does not allow stays
   listed but disabled, and says why in its title and in screen-reader
   text.** MET.
   Code: `KT:87` (`roleMay`), `KT:98` (`operationDisabledReason`), `KT:122`
   (`enabledOperations`), `KD:422` (`title`), `KD:425` (`sr-only`).
   Test: `T-KDT:221`, `T-KDT:228`, `T-KDT:235`, `T-KDT:257`, `T-KDT:276`;
   `web/app/test/comp_keydetail.test.ts:89`, `:105`.
10. **Tabs the role cannot use are hidden.** MET.
    Code: `KT:49` (`visibleKeyTabs`), `KD:39`. Test: `T-KDT:103`.
11. **Arrow keys, Home and End move between tabs; only the active tab has a
    tab stop and the panel is labelled by its tab.** MET.
    Code: `KD:56`-`KD:62`, `KD:289`, `KD:302`. Test: `T-KDT:173`,
    `T-KDT:193`.
12. **`#/keys/<id>[/<tab>[/<op>]]` opens a key on a tab (and operation).**
    MET.
    Code: `KT:127` (`keyDetailPath`), `KT:149` (`parseKeyDetailPath`),
    `web/app/src/stores/router.svelte.ts:84`, `KD:43` (initial tab).
    Test: `T-KDT:322`, `T-KDT:333`, `T-KDT:355`, `T-KDT:365`; `T-KV:345`,
    `T-KV:395`.
13. **The old `#/keys/<id>/<op>`, `/rotate` and `/delete` links redirect to the
    matching tab, in place.** MET.
    Code: `KT:149`, `web/app/src/stores/router.svelte.ts:88`, `:100`
    (`replaceState`). Test: `T-KDT:342`; `T-KV:384`; `E2E:112`.
14. **A key link that arrives while the drawer is open shows the section it
    names; a row click opens on Overview.** MET (review fix `6ac2676c1`).
    Code: `web/app/src/views/KeysView.svelte:284` (`{#key detailSeq}`),
    `KD:43`. Test: `T-KV:353`, `T-KV:374`.
15. **FROST import: the FROST page has an Import button for a role with
    `keys:import`; it takes one participant's key package as JSON, checks it
    is an object with every required field, and imports it through the FROST
    import API.** MET.
    Code: `web/app/src/views/FrostView.svelte:188` (gate), `:54`
    (`parsePackage`), `:83` (`importPackage`), `:88` (`frost.importKey`).
    Test: `T-FI:89`, `T-FI:112`, `T-FI:155`.
16. **A malformed package or a server refusal stays inside the dialog;
    closing the dialog by any path drops the pasted secret share.** MET
    (review fix `817b261dd`).
    Code: `web/app/src/views/FrostView.svelte:77` (`closeImport`), `:83`.
    Test: `T-FI:112`, `T-FI:144`, `T-FI:129`.
17. **Image signing keys page in the Keys place at `#/signing-keys`, gated on
    `attestation_signing_keys:list`, listing the key that signs each
    repository with a link to that key; an unbound repository uses the
    tenant release key.** MET.
    Code: `web/app/src/lib/nav.ts:79`, `web/app/src/stores/router.svelte.ts:74`,
    `web/app/src/App.svelte:66`, `web/app/src/views/SigningKeysView.svelte:16`,
    `:165` (key link). Test: `T-SK:90`, `T-SK:100`, `T-SK:110`, `T-SK:117`.
18. **A role that may bind can bind a repository to any non-symmetric key from
    the key list (signers are listed per backend, each named by backend and
    key ID, through the shared symmetric-key classifier), or unbind it (confirmed by typing the repository name) to
    fall back to the tenant release key.** MET (confirm: review fix
    `817b261dd`).
    Code: `web/app/src/views/SigningKeysView.svelte:52` (non-symmetric
    filter), `:67` (`bind`), `:94` (`askUnbind`), `:99` (`unbind`), `:138`
    (bind gate), `:252` (confirmation). Test: `T-SK:124`, `T-SK:144`,
    `T-SK:159`, `T-SK:175`, `T-SK:196`.
19. **A role that may get can ask which key signs a repository.** MET.
    Code: `web/app/src/views/SigningKeysView.svelte:116` (`resolveKey`,
    `signingKeys.resolve`). Test: `T-SK:185`, `T-SK:196`.
20. **Row text: the console is served by `xkmsd` at `/ui/` and by the
    `xkms-console` desktop shell, so both embed roots carry this build.**
    MET. The embed roots `web/dist`, `web/app/dist` and
    `web/desktop/frontend/dist` on main equal the branch's final rebuild
    `f11a953cc`. Test: `web/embed_test.go:81`
    (`TestDesktopBundleMatchesDaemonBundle`),
    `web/app/test/embedded_bundle.test.ts:17`.

21. **Operations also holds HMAC, rewrap, data keys and batch, each offered
    only for a key type that allows it and disabled with a reason
    otherwise.** MET.
    Code: `KT` (`KEY_OPERATIONS`: `hmac`, `rewrap`, `data-key`, `batch`),
    `web/app/src/lib/keyCrypto.ts` (calls to the existing `/keys/{id}/hmac`,
    `/hmac/verify`, `/keys/rewrap`, `/data-key`, `/wrapped-data-key`,
    `/encrypt-batch` and `/decrypt-batch` routes through the SDK HTTP core,
    since the TS SDK has no typed call for them),
    `web/app/src/components/keys/{Hmac,Rewrap,DataKey,Batch}Panel.svelte`.
    Test: `T-KDT`, `web/app/test/comp_key_crypto_ops.test.ts`.
22. **Keys place lists Keys, Import, FROST, Random and hash, Key safety,
    Image signing keys and Sign server.** MET. Code: `web/app/src/lib/nav.ts` (Keys place).
    Test: `web/app/test/view_key_import.test.ts` (order).
23. **Import (incl. FROST) at `#/import`, gated on `keys:import`: opens the
    import wizard and links to the FROST key package import, or says FROST is
    off.** MET. `#/import`, not `#/keys/import`, because `#/keys/<id>` reads
    any segment as a key id. Code: `web/app/src/views/KeyImportView.svelte`.
    Test: `web/app/test/view_key_import.test.ts`.
24. **Random and hash tools at `#/key-tools`, gated on `keys:verify` (the
    permission `/random` and `/hash` check).** MET.
    Code: `web/app/src/views/KeyToolsView.svelte`.
    Test: `web/app/test/view_key_tools.test.ts`.
25. **Key safety at `#/key-safety`, gated on `keys:get`, showing the
    `/safety/report` usage report.** MET.
    Code: `web/app/src/views/KeySafetyView.svelte`.
    Test: `web/app/test/view_key_tools.test.ts`.
26. **Sign server in the Keys place.** MET, as a page that calls no API.
    The sign server has no REST route; it serves a unix socket only
    (`docs/sign-server/api.md`), and the issue rules out a backend change.
    So `#/sign-server` (gated on `keys:list`, last item of the Keys place)
    says what the sign server is, that the console cannot reach it, and how
    a consumer's PKCS#11 module points at its socket.
    Code: `web/app/src/views/SignServerView.svelte`, `web/app/src/lib/nav.ts`.
    Test: `web/app/test/view_sign_server.test.ts`,
    `web/app/test/view_key_import.test.ts` (order).
27. **Playwright: open a key, switch tabs, run an operation against the mock
    API.** MET in code: `E2E:81` (sign), `E2E:112` (old link). Not run in the
    lane container: Chromium needs `libasound.so.2`, which the container
    lacks; CI runs it.

## Outcome

Items 1 to 27 are MET on the branch. Item 26 (Sign server) is a page that
describes the sign server and calls no API, because the sign server has no
network route and the issue rules out a backend change; a live sign server
view needs a REST route in another row. The changelog entries under `.changelog/unreleased/`
are outside web/app; they follow the repo's per-PR changelog rule.
