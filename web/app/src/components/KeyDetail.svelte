<script lang="ts">
  import { untrack } from "svelte";
  import FingerprintGlyph from "./FingerprintGlyph.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { textToB64, randomB64 } from "$lib/b64.ts";
  import { listBackendCerts } from "$lib/certList.ts";
  import Alert from "$components/Alert.svelte";
  import { drawerA11y } from "$components/Modal.svelte";
  import EncryptPanel from "$components/keys/EncryptPanel.svelte";
  import DecryptPanel from "$components/keys/DecryptPanel.svelte";
  import WrapPanel from "$components/keys/WrapPanel.svelte";
  import DerivePanel from "$components/keys/DerivePanel.svelte";
  import TransferPanel from "$components/keys/TransferPanel.svelte";
  import HmacPanel from "$components/keys/HmacPanel.svelte";
  import RewrapPanel from "$components/keys/RewrapPanel.svelte";
  import DataKeyPanel from "$components/keys/DataKeyPanel.svelte";
  import BatchPanel from "$components/keys/BatchPanel.svelte";
  import {
    KEY_OPERATIONS,
    KEY_TABS,
    enabledOperations,
    operationDisabledReason,
    visibleKeyTabs,
    STATUS_UNREAD,
    type KeyOperation,
    type KeyTab,
  } from "$lib/keyDetailTabs.ts";
  import { keyStatus } from "$lib/keyCrypto.ts";
  import type { KeyInfo, KeyVersionInfo, KeyVersionState } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
    /** Every visible key — the wrap panel needs them for its target picker. */
    allKeys: KeyInfo[];
    onClose: () => void;
    onChanged: () => void;
    /** The section to open first, e.g. from a #/keys/<id>/<tab> link. */
    initialTab?: KeyTab;
    /** The operation to open first on the Operations section. */
    initialOp?: KeyOperation;
    /**
     * The type of the backend that holds the key, from the backend list:
     * HMAC and the cipher modes follow it. Undefined when not known.
     */
    backendType?: string;
  }
  let { keyInfo, allKeys, onClose, onChanged, initialTab, initialOp, backendType }: Props = $props();

  const tabs = $derived(visibleKeyTabs(keyInfo, can));
  // The props seed the first section only: KeysView remounts this drawer
  // (a {#key} block) for every key it opens, so a later link that names
  // another section arrives as a fresh drawer, not as a changed prop.
  let chosen = $state<KeyTab>(untrack(() => initialTab) ?? "overview");
  const tab = $derived<KeyTab>(tabs.includes(chosen) ? chosen : "overview");
  const allOps: KeyOperation[] = KEY_OPERATIONS.map((o) => o.id);
  let chosenOp = $state<KeyOperation | null>(untrack(() => initialOp) ?? null);

  function tabLabel(id: KeyTab): string {
    return KEY_TABS.find((t) => t.id === id)?.label ?? id;
  }

  function opLabel(id: KeyOperation): string {
    return KEY_OPERATIONS.find((o) => o.id === id)?.label ?? id;
  }

  // Arrow keys, Home and End move between the tabs of one tab list.
  function arrowNav<T extends string>(e: KeyboardEvent, list: T[], current: T, pick: (t: T) => void, prefix: string): void {
    const i = list.indexOf(current);
    let next = i;
    if (e.key === "ArrowRight") next = (i + 1) % list.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + list.length) % list.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = list.length - 1;
    else return;
    e.preventDefault();
    const t = list[next];
    if (t === undefined) return;
    pick(t);
    document.getElementById(`${prefix}${t}`)?.focus();
  }

  // Versions section: read-only list of the open key's versions.
  let versions = $state<KeyVersionInfo[] | null>(null);
  let versionsErr = $state<string | null>(null);
  let versionsFor = "";

  async function loadVersions(id: string, backend: string): Promise<void> {
    versionsErr = null;
    try {
      const resp = await getSDKClient().keys.versions.list(id, backend);
      versions = resp.versions;
    } catch (e) {
      versionsErr = e instanceof Error ? e.message : String(e);
    }
  }

  // Overview state is the current version's; created is the first version's.
  const currentVersion = $derived(versions?.find((v) => v.current));
  const firstCreated = $derived(
    versions?.slice().sort((a, b) => a.version - b.version).find((v) => v.created_at)?.created_at ?? "",
  );
  const stateLabel = $derived(
    currentVersion ? currentVersion.state.charAt(0).toUpperCase() + currentVersion.state.slice(1) : "",
  );

  // The current version's state gates the operations; unknown while loading
  // or when the role cannot list versions (the server then has the last word).
  const keyState = $derived<KeyVersionState | undefined>(currentVersion?.state);

  // The key's own status: disabling or revoking a key keeps its current
  // version enabled, so the operations read it from the key's metadata when
  // the role may (keys get). Unknown when the role cannot read metadata (the
  // server then has the last word); STATUS_UNREAD when the lookup failed,
  // which closes the gate until a retry reads it. The lookup re-runs when
  // the grant arrives: a link opened before the session loaded asks then.
  let status = $state<string | null | undefined>(undefined);
  let statusErr = $state<string | null>(null);
  let statusSeq = $state(0);
  let statusFor = "";
  $effect(() => {
    const mayGet = can("keys", "get");
    const k = JSON.stringify([keyInfo.backend, keyInfo.key_id, mayGet, statusSeq]);
    if (k === statusFor) return;
    statusFor = k;
    status = undefined;
    statusErr = null;
    if (!mayGet) return;
    const info = keyInfo;
    keyStatus(info)
      .then((st) => {
        if (statusFor === k) status = st;
      })
      .catch((e: unknown) => {
        if (statusFor !== k) return;
        status = STATUS_UNREAD;
        statusErr = e instanceof Error ? e.message : String(e);
      });
  });

  const ops = $derived(enabledOperations(keyInfo, keyState, can, status, backendType));
  const op = $derived<KeyOperation | undefined>(chosenOp !== null && ops.includes(chosenOp) ? chosenOp : ops[0]);

  function disabledReason(o: KeyOperation): string | null {
    return operationDisabledReason(o, keyInfo, keyState, can, status, backendType);
  }

  // Activity: the key's version history, newest first.
  const activity = $derived(
    (versions ?? [])
      .slice()
      .sort((a, b) => b.version - a.version)
      .map((v) => ({
        version: v.version,
        at: v.created_at ?? "",
        text: `Version ${v.version} created${v.current ? " (current)" : ""}; now ${v.state}.`,
      })),
  );

  // Policy: the keys actions this role holds on the key.
  const ACCESS_ACTIONS = ["get", "sign", "verify", "encrypt", "decrypt", "wrap", "derive", "rotate", "delete", "export"];

  $effect(() => {
    if (!tabs.includes("versions")) return;
    const k = `${keyInfo.backend}/${keyInfo.key_id}`;
    if (k === versionsFor) return;
    versionsFor = k;
    versions = null;
    void loadVersions(keyInfo.key_id, keyInfo.backend);
  });

  const versionStateClass: Record<KeyVersionState, string> = {
    enabled: "text-verdigris-text",
    disabled: "text-ochre-text",
    retired: "text-wax-text",
  };

  // Sign panel.
  let signData = $state("");
  let signHash = $state("sha256");
  let signResult = $state<string | null>(null);
  let signBusy = $state(false);
  let signErr = $state<string | null>(null);

  async function doSign(): Promise<void> {
    signBusy = true;
    signErr = null;
    signResult = null;
    try {
      const resp = await getSDKClient().keys.sign(keyInfo.key_id, {
        backend: keyInfo.backend,
        data: textToB64(signData),
        hash: signHash,
      });
      signResult = resp.signature;
    } catch (e) {
      signErr = e instanceof Error ? e.message : String(e);
    } finally {
      signBusy = false;
    }
  }

  // Verify panel.
  let verifyData = $state("");
  let verifySig = $state("");
  let verifyHash = $state("sha256");
  let verifyResult = $state<boolean | null>(null);
  let verifyBusy = $state(false);
  let verifyErr = $state<string | null>(null);

  async function doVerify(): Promise<void> {
    verifyBusy = true;
    verifyErr = null;
    verifyResult = null;
    try {
      const resp = await getSDKClient().keys.verify(keyInfo.key_id, {
        backend: keyInfo.backend,
        data: textToB64(verifyData),
        signature: verifySig,
        hash: verifyHash,
      });
      verifyResult = resp.valid;
    } catch (e) {
      verifyErr = e instanceof Error ? e.message : String(e);
    } finally {
      verifyBusy = false;
    }
  }

  // Advanced hardware-capability operations. These mirror the xkmsctl verbs
  // (key attest / export-material); a backend that lacks the capability answers
  // 501, which surfaces here as the error rather than a silent no-op.
  let advBusy = $state(false);
  let advErr = $state<string | null>(null);
  let attestResult = $state<string | null>(null);
  let materialResult = $state<string | null>(null);

  async function attest(): Promise<void> {
    advBusy = true;
    advErr = null;
    attestResult = null;
    try {
      const resp = await getSDKClient().keys.attest({
        backend: keyInfo.backend,
        key_id: keyInfo.key_id,
        nonce: randomB64(32),
      });
      attestResult = JSON.stringify(resp, null, 2);
    } catch (e) {
      advErr = e instanceof Error ? e.message : String(e);
    } finally {
      advBusy = false;
    }
  }

  async function exportMaterial(): Promise<void> {
    advBusy = true;
    advErr = null;
    materialResult = null;
    try {
      const resp = await getSDKClient().keys.exportMaterial(keyInfo.key_id, keyInfo.backend);
      materialResult = resp.key_material;
      showToast("warning", "Raw key material exported — handle it as a secret.");
    } catch (e) {
      advErr = e instanceof Error ? e.message : String(e);
    } finally {
      advBusy = false;
    }
  }

  // The certificate saved for this key, found on the key's backend; certificates share the key's id.
  let certId = $state<string | null>(null);

  async function findCert(k: KeyInfo): Promise<void> {
    certId = null;
    if (!can("certs", "list")) return;
    try {
      const certs = await listBackendCerts(getSDKClient(), k.backend);
      if (certs.some((c) => c.key_id === k.key_id) && k.key_id === keyInfo.key_id && k.backend === keyInfo.backend) {
        certId = k.key_id;
      }
    } catch {
      // No certificate link when the list cannot be read.
    }
  }

  $effect(() => {
    void findCert(keyInfo);
  });

  let opBusy = $state(false);

  async function rotate(): Promise<void> {
    opBusy = true;
    try {
      const resp = await getSDKClient().keys.rotate(keyInfo.key_id, keyInfo.backend);
      showToast("success", `Key "${keyInfo.key_id}" rotated.`);
      if (resp.certificate_reissue_required) {
        showToast(
          "warning",
          `Key "${keyInfo.key_id}" has a certificate, which still certifies the previous version: re-issue it.`,
        );
      }
      onChanged();
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    } finally {
      opBusy = false;
    }
  }

  async function del(): Promise<void> {
    opBusy = true;
    try {
      await getSDKClient().keys.delete(keyInfo.key_id, keyInfo.backend);
      showToast("success", `Key "${keyInfo.key_id}" deleted.`);
      onChanged();
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    } finally {
      opBusy = false;
    }
  }
</script>

<div class="drawer drawer-end drawer-open">
  <div class="drawer-side">
    <button class="drawer-overlay" aria-label="Close" onclick={onClose}></button>
    <div
      class="w-full max-w-xl bg-base-100 h-full p-6 overflow-y-auto"
      role="dialog"
      aria-modal="true"
      aria-labelledby="key-detail-title"
      tabindex="-1"
      use:drawerA11y={{ onClose }}
    >
      <div class="flex items-start justify-between mb-4">
        <div>
          <h2 id="key-detail-title" class="text-xl font-semibold flex items-center gap-2">
            <FingerprintGlyph fingerprint={keyInfo.key_id} size={24} decorative />
            <span class="font-id">{keyInfo.key_id}</span>
          </h2>
          <p class="text-sm text-base-content/60">{keyInfo.key_type} · {keyInfo.algorithm} · {keyInfo.backend}</p>
        </div>
        <button class="btn btn-ghost btn-sm btn-square" aria-label="Close" onclick={onClose}>✕</button>
      </div>

      <div role="tablist" aria-label="Key sections" class="tabs tabs-bordered mb-4">
        {#each tabs as t (t)}
          <button
            role="tab"
            id={`kd-tab-${t}`}
            class="tab"
            class:tab-active={tab === t}
            aria-selected={tab === t}
            aria-controls="kd-panel"
            tabindex={tab === t ? 0 : -1}
            onclick={() => (chosen = t)}
            onkeydown={(e) => arrowNav(e, tabs, tab, (n) => (chosen = n), "kd-tab-")}>{tabLabel(t)}</button
          >
        {/each}
      </div>

      <div role="tabpanel" id="kd-panel" aria-labelledby={`kd-tab-${tab}`}>
      {#if tab === "overview"}
        <div class="flex items-start gap-4">
          <FingerprintGlyph fingerprint={keyInfo.key_id} size={48} decorative />
          <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            {#if stateLabel}<dt class="text-base-content/60">State</dt><dd>{stateLabel}</dd>{/if}
            <dt class="text-base-content/60">Algorithm</dt><dd>{keyInfo.algorithm}</dd>
            <dt class="text-base-content/60">Type</dt><dd>{keyInfo.key_type}</dd>
            <dt class="text-base-content/60">Backend</dt><dd>{keyInfo.backend}</dd>
            {#if keyInfo.key_version !== undefined}<dt class="text-base-content/60">Version</dt><dd>{keyInfo.key_version}</dd>{/if}
            {#if firstCreated}<dt class="text-base-content/60">Created</dt><dd>{firstCreated}</dd>{/if}
          </dl>
        </div>
        {#if certId}
          <div class="mt-4">
            <div class="text-xs uppercase text-base-content/60 mb-1">Certificate</div>
            <a
              href={`#/certs/${encodeURIComponent(certId)}?backend=${encodeURIComponent(keyInfo.backend)}`}
              aria-label={`Open certificate ${certId}`}
              class="font-id break-all underline">{certId}</a
            >
          </div>
        {/if}
      {:else if tab === "versions"}
        {#if versionsErr}<Alert kind="error"><span>{versionsErr}</span></Alert>{/if}
        {#if versions === null && !versionsErr}
          <p class="text-sm text-base-content/60">Loading versions…</p>
        {:else if versions !== null && versions.length === 0}
          <p class="text-sm text-base-content/60">This key has no recorded versions.</p>
        {:else if versions !== null}
          <table class="table table-sm">
            <thead><tr><th>Version</th><th>State</th><th>Created</th></tr></thead>
            <tbody>
              {#each versions as v (v.version)}
                <tr>
                  <td>{v.version}{#if v.current} <span class="badge badge-sm ml-1">Current</span>{/if}</td>
                  <td class={versionStateClass[v.state]}>{v.state.charAt(0).toUpperCase() + v.state.slice(1)}</td>
                  <td>{v.created_at ?? "Not recorded"}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      {:else if tab === "public-key"}
        {#if keyInfo.public_key_pem}
          <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto">{keyInfo.public_key_pem}</pre>
        {:else}
          <p class="text-sm text-base-content/60">The backend did not return a public key for this key.</p>
        {/if}
      {:else if tab === "policy"}
        <div class="space-y-4 text-sm">
          <section aria-labelledby="kd-policy-access">
            <h3 id="kd-policy-access" class="font-medium mb-1">Access</h3>
            <ul class="grid grid-cols-2 gap-x-4">
              {#each ACCESS_ACTIONS as a (a)}
                <li>
                  <span class="font-id">keys:{a}</span>
                  {#if can("keys", a)}
                    <span class="text-verdigris-text">allowed</span>
                  {:else}
                    <span class="text-wax-text">not allowed</span>
                  {/if}
                </li>
              {/each}
            </ul>
          </section>
          <section aria-labelledby="kd-policy-rotation">
            <h3 id="kd-policy-rotation" class="font-medium mb-1">Rotation</h3>
            <p class="text-base-content/60 mb-2">
              {#if keyInfo.key_version !== undefined}Current version {keyInfo.key_version}. {/if}Rotating adds a new
              version; earlier versions still decrypt and verify.
            </p>
            {#if can("keys", "rotate")}
              <button class="btn btn-sm" onclick={rotate} disabled={opBusy}>Rotate</button>
            {:else}
              <p class="text-base-content/60">Your role does not hold the keys rotate permission.</p>
            {/if}
          </section>
          <section aria-labelledby="kd-policy-tpm">
            <h3 id="kd-policy-tpm" class="font-medium mb-1">TPM key policy</h3>
            <p class="text-base-content/60">
              The TPM key policy is chosen when the key is generated on a TPM backend; named policies are
              managed in <a class="link" href="#/tpm/policies">TPM Policies</a>.
            </p>
          </section>
        </div>
      {:else if tab === "activity"}
        {#if versionsErr}<Alert kind="error"><span>{versionsErr}</span></Alert>{/if}
        {#if versions === null && !versionsErr}
          <p class="text-sm text-base-content/60">Loading activity…</p>
        {:else if activity.length === 0}
          <p class="text-sm text-base-content/60">No activity is recorded for this key.</p>
        {:else}
          <ol class="text-sm space-y-1">
            {#each activity as ev (ev.version)}
              <li><span class="text-base-content/60 font-id">{ev.at || "Not recorded"}</span> {ev.text}</li>
            {/each}
          </ol>
        {/if}
      {:else if tab === "lifecycle"}
        <div class="flex gap-2">
          {#if can("keys", "delete")}
            <button class="btn btn-sm btn-error btn-outline" onclick={del} disabled={opBusy}>Delete</button>
          {/if}
        </div>
      {:else if tab === "operations"}
        {#if statusErr !== null}
          <Alert kind="error" class="mb-3">
            <span>The key's status could not be read, so no operation runs until it is: {statusErr}</span>
            <button class="btn btn-sm" onclick={() => statusSeq++}>Retry</button>
          </Alert>
        {/if}
        <div role="tablist" aria-label="Operations" class="tabs tabs-bordered tabs-sm mb-4 flex-wrap">
          {#each allOps as o (o)}
            {@const reason = disabledReason(o)}
            {#if reason === null}
              <button
                role="tab"
                id={`kd-op-${o}`}
                class="tab"
                class:tab-active={op === o}
                aria-selected={op === o}
                aria-controls="kd-op-panel"
                tabindex={op === o ? 0 : -1}
                onclick={() => (chosenOp = o)}
                onkeydown={(e) => arrowNav(e, ops, op ?? o, (n) => (chosenOp = n), "kd-op-")}>{opLabel(o)}</button
              >
            {:else}
              <button
                role="tab"
                id={`kd-op-${o}`}
                class="tab tab-disabled"
                aria-selected="false"
                aria-disabled="true"
                aria-describedby={`kd-op-${o}-why`}
                tabindex="-1"
                title={reason}
                >{opLabel(o)}</button
              >
              <span id={`kd-op-${o}-why`} class="sr-only">{reason}</span>
            {/if}
          {/each}
        </div>
        <div role="tabpanel" id="kd-op-panel" aria-labelledby={`kd-op-${op}`}>
      {#if op === undefined}
        <p class="text-sm text-base-content/60">No operation can run on this key; each one above says why.</p>
      {:else if op === "sign"}
        <div class="space-y-3">
          <label class="form-control">
            <span class="label-text">Message</span>
            <textarea class="textarea textarea-bordered" bind:value={signData} rows="3"></textarea>
          </label>
          <label class="form-control">
            <span class="label-text">Hash</span>
            <select class="select select-bordered" bind:value={signHash}>
              <option>sha256</option><option>sha384</option><option>sha512</option>
            </select>
          </label>
          <button class="btn btn-primary btn-sm" onclick={doSign} disabled={signBusy}>Sign</button>
          {#if signErr}<Alert kind="error"><span>{signErr}</span></Alert>{/if}
          {#if signResult}
            <div>
              <div class="text-xs uppercase text-base-content/60 mb-1">Signature (base64)</div>
              <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all">{signResult}</pre>
            </div>
          {/if}
        </div>
      {:else if op === "verify"}
        <div class="space-y-3">
          <label class="form-control">
            <span class="label-text">Message</span>
            <textarea class="textarea textarea-bordered" bind:value={verifyData} rows="2"></textarea>
          </label>
          <label class="form-control">
            <span class="label-text">Signature (base64)</span>
            <textarea class="textarea textarea-bordered" bind:value={verifySig} rows="2"></textarea>
          </label>
          <label class="form-control">
            <span class="label-text">Hash</span>
            <select class="select select-bordered" bind:value={verifyHash}>
              <option>sha256</option><option>sha384</option><option>sha512</option>
            </select>
          </label>
          <button class="btn btn-primary btn-sm" onclick={doVerify} disabled={verifyBusy}>Verify</button>
          {#if verifyErr}<Alert kind="error"><span>{verifyErr}</span></Alert>{/if}
          {#if verifyResult !== null}
            <Alert kind={verifyResult ? "success" : "error"}>
              <span>{verifyResult ? "Signature is valid." : "Signature is NOT valid."}</span>
            </Alert>
          {/if}
        </div>
      {:else if op === "encrypt"}
        <EncryptPanel {keyInfo} {backendType} />
      {:else if op === "decrypt"}
        <DecryptPanel {keyInfo} {backendType} />
      {:else if op === "hmac"}
        <HmacPanel {keyInfo} />
      {:else if op === "wrap"}
        <WrapPanel {keyInfo} {allKeys} {onChanged} />
      {:else if op === "rewrap"}
        <RewrapPanel {keyInfo} {allKeys} {backendType} />
      {:else if op === "derive"}
        <DerivePanel {keyInfo} />
      {:else if op === "data-key"}
        <DataKeyPanel {keyInfo} />
      {:else if op === "batch"}
        <BatchPanel {keyInfo} />
      {:else if op === "transfer"}
        <TransferPanel {keyInfo} {onChanged} />
      {:else if op === "attestation"}
        <div class="space-y-4">
          {#if advErr}<Alert kind="error"><span>{advErr}</span></Alert>{/if}

          <div>
            <h3 class="font-medium text-sm">Attestation</h3>
            <p class="text-xs text-base-content/60 mb-2">
              Ask the backend to prove this key was created in hardware and never
              left it. A fresh 32-byte nonce is generated per request.
            </p>
            <button class="btn btn-sm" onclick={attest} disabled={advBusy}>Request attestation</button>
            {#if attestResult}
              <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto mt-2 max-h-64">{attestResult}</pre>
            {/if}
          </div>

          {#if can("keys", "export")}
            <div>
              <h3 class="font-medium text-sm">Export raw key material</h3>
              <p class="text-xs text-base-content/60 mb-2">
                Returns the plaintext symmetric key. Only exportable keys on
                capable backends allow this; prefer wrapped export for transfer.
              </p>
              <button class="btn btn-sm btn-warning btn-outline" onclick={exportMaterial} disabled={advBusy}>
                Export material
              </button>
              {#if materialResult}
                <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto mt-2 break-all">{materialResult}</pre>
              {/if}
            </div>
          {/if}

        </div>
      {/if}
        </div>
      {/if}
      </div>
    </div>
  </div>
</div>
