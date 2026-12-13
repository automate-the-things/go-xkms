<script lang="ts">
  // Encrypt panel. Which of the two REST operations this drives is decided by
  // the key, not by the operator: a symmetric key goes to POST
  // /keys/{id}/encrypt (AEAD, returns nonce + tag), an asymmetric key to
  // /keys/{id}/encrypt-asym (RSA-OAEP, returns ciphertext only). Presenting
  // one "Encrypt" affordance and routing internally keeps the operator from
  // having to know which verb their key supports.
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { textToB64, bytesToB64, randomB64, isB64, b64Bytes } from "$lib/b64.ts";
  import { isSymmetric } from "$lib/keyDetailTabs.ts";
  import {
    sealedRecord,
    tagSizeBytes,
    TAG_SIZE_ERROR,
    cipherModes,
    isAuthenticatedMode,
    CBC_UNAUTHENTICATED,
    type Sealed,
  } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
    /** The type of the backend that holds the key; the modes it runs follow it. */
    backendType?: string;
  }
  let { keyInfo, backendType }: Props = $props();

  // The modes this key and its backend run: CBC only where the backend's
  // encrypter implements it, and the default named after the key's cipher.
  const modes = $derived(cipherModes(keyInfo, backendType));

  // The classifier that enables the tab: the daemon lists an AES key as
  // key_type SECRET with algorithm aes256-gcm, not as "symmetric".
  const symmetric = $derived(isSymmetric(keyInfo));

  // Input may be typed text or an uploaded file; a file is the only way to
  // encrypt bytes that are not valid UTF-8.
  let inputMode = $state<"text" | "base64" | "file">("text");
  let plainText = $state("");
  let plainB64 = $state("");
  let fileName = $state<string | null>(null);

  // Symmetric options.
  let mode = $state("");
  let aad = $state("");
  let nonce = $state("");
  let tagSize = $state<number | undefined>(undefined);

  // Asymmetric options.
  let hash = $state("sha256");

  let busy = $state(false);
  let err = $state<string | null>(null);
  // A symmetric result is the whole seal: the response (gcm_nonce_mode is
  // "random" under FIPS-only AES-GCM; key_version opens CBC once a key has
  // several versions) and what was submitted to make it.
  let result = $state<Sealed | null>(null);

  // Only the fields the operation actually returned, so the template never has
  // to reason about an optional inside an {#each}.
  const outputs = $derived.by((): Array<{ label: string; value: string }> => {
    if (result === null) return [];
    const fields: Array<[string, string | undefined]> = [
      ["Sealed record", symmetric ? sealedRecord(result) : undefined],
      ["Ciphertext", result.ciphertext],
      ["Nonce", result.nonce],
      ["Tag", result.tag],
      ["IV", result.iv],
      ["GCM nonce mode", result.gcm_nonce_mode],
      ["Key version", result.key_version?.toString()],
    ];
    return fields
      .filter((f): f is [string, string] => f[1] !== undefined && f[1] !== "")
      .map(([label, value]) => ({ label, value }));
  });

  async function onFile(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    fileName = file.name;
    plainB64 = bytesToB64(new Uint8Array(await file.arrayBuffer()));
  }

  // plaintext resolves the three input modes to the single base64 field the
  // API takes. Returns null when the operator's base64 does not parse, so the
  // request is never sent with a malformed body.
  function plaintext(): string | null {
    if (inputMode === "text") return textToB64(plainText);
    if (!isB64(plainB64)) return null;
    return plainB64.trim();
  }

  async function run(): Promise<void> {
    const pt = plaintext();
    if (pt === null) {
      err = "Plaintext is not valid base64.";
      return;
    }
    if (nonce !== "" && !isB64(nonce)) {
      err = "Nonce is not valid base64.";
      return;
    }
    if (aad !== "" && !isB64(aad)) {
      err = "Additional authenticated data is not valid base64.";
      return;
    }
    const sentTagSize = tagSizeBytes(tagSize);
    if (symmetric && sentTagSize === null) {
      err = TAG_SIZE_ERROR;
      return;
    }
    const sentAad = aad.trim();
    // The mode is read once: the request and the record both describe the
    // ciphertext the submitted mode made, whatever the selector shows later.
    const sentMode = modes.some((m) => m.value === mode) ? mode : "";

    busy = true;
    err = null;
    result = null;
    try {
      const client = getSDKClient();
      if (symmetric) {
        const resp = await client.keys.encrypt(keyInfo.key_id, {
          backend: keyInfo.backend,
          plaintext: pt,
          ...(sentMode !== "" ? { mode: sentMode } : {}),
          ...(sentAad !== "" ? { additional_data: sentAad } : {}),
          ...(nonce !== "" ? { nonce: nonce.trim() } : {}),
          ...(sentTagSize !== undefined && sentTagSize !== null ? { tag_size: sentTagSize } : {}),
        });
        result = {
          ...resp,
          ...(sentMode !== "" ? { mode: sentMode } : {}),
          ...(sentTagSize !== undefined && sentTagSize !== null ? { tag_size: sentTagSize } : {}),
          ...(sentAad !== "" ? { additional_data: sentAad } : {}),
        };
      } else {
        const resp = await client.keys.encryptAsym(keyInfo.key_id, {
          backend: keyInfo.backend,
          plaintext: pt,
          hash,
        });
        result = { ciphertext: resp.ciphertext };
      }
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function copy(value: string, label: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      showToast("success", `${label} copied.`);
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    }
  }
</script>

<div class="space-y-3">
  <p class="text-xs text-base-content/60">
    {#if symmetric}
      {#if isAuthenticatedMode(mode)}
        AEAD encryption on the server. The nonce and authentication tag come back
        with the ciphertext — <strong>all three</strong> are required to decrypt.
      {:else}
        Unauthenticated AES-CBC encryption on the server. The IV comes back with
        the ciphertext; both are required to decrypt.
      {/if}
    {:else}
      RSA-OAEP encryption against this key's public half. Plaintext is limited
      by the modulus size; wrap a symmetric key for anything larger.
    {/if}
  </p>

  <div role="tablist" class="tabs tabs-boxed tabs-sm w-fit">
    <button role="tab" class="tab" class:tab-active={inputMode === "text"} onclick={() => (inputMode = "text")}>Text</button>
    <button role="tab" class="tab" class:tab-active={inputMode === "base64"} onclick={() => (inputMode = "base64")}>Base64</button>
    <button role="tab" class="tab" class:tab-active={inputMode === "file"} onclick={() => (inputMode = "file")}>File</button>
  </div>

  {#if inputMode === "text"}
    <label class="form-control">
      <span class="label-text">Plaintext</span>
      <textarea class="textarea textarea-bordered font-mono text-sm" rows="3" bind:value={plainText}></textarea>
    </label>
  {:else if inputMode === "base64"}
    <label class="form-control">
      <span class="label-text">Plaintext (base64)</span>
      <textarea class="textarea textarea-bordered font-mono text-xs" rows="3" bind:value={plainB64}></textarea>
      {#if plainB64 !== ""}
        <span class="label-text-alt {isB64(plainB64) ? '' : 'text-wax-text'}">
          {isB64(plainB64) ? `${b64Bytes(plainB64)} bytes` : "not valid base64"}
        </span>
      {/if}
    </label>
  {:else}
    <label class="form-control">
      <span class="label-text">File</span>
      <input type="file" class="file-input file-input-bordered file-input-sm" onchange={onFile} />
      {#if fileName}
        <span class="label-text-alt">{fileName} · {b64Bytes(plainB64)} bytes</span>
      {/if}
    </label>
  {/if}

  {#if symmetric}
    <div class="grid grid-cols-2 gap-3">
      <label class="form-control">
        <span class="label-text">Mode</span>
        <select class="select select-bordered select-sm" bind:value={mode} disabled={busy}>
          {#each modes as m (m.value)}
            <option value={m.value}>{m.label}</option>
          {/each}
        </select>
      </label>
      <label class="form-control">
        <span class="label-text">Tag size (bytes, AES-GCM 12-16)</span>
        <input type="number" class="input input-bordered input-sm" placeholder="default" bind:value={tagSize} />
      </label>
    </div>
    <label class="form-control">
      <span class="label-text">Additional authenticated data (base64, optional)</span>
      <input class="input input-bordered input-sm font-mono text-xs" bind:value={aad} />
    </label>
    {#if !isAuthenticatedMode(mode)}
      <Alert kind="warning"><span>{CBC_UNAUTHENTICATED}</span></Alert>
    {/if}
    <div class="form-control">
      <div class="flex items-center justify-between">
        <label class="label-text" for="encrypt-nonce">Nonce (base64, optional)</label>
        <button class="btn btn-ghost btn-xs" onclick={() => (nonce = randomB64(12))}>Generate 12 bytes</button>
      </div>
      <input id="encrypt-nonce" class="input input-bordered input-sm font-mono text-xs" bind:value={nonce} />
      <span class="label-text-alt">
        Leave empty and the server generates one. Never reuse a nonce with the
        same key.
      </span>
    </div>
  {:else}
    <label class="form-control">
      <span class="label-text">OAEP hash</span>
      <select class="select select-bordered select-sm" bind:value={hash}>
        <option>sha256</option><option>sha384</option><option>sha512</option>
      </select>
    </label>
  {/if}

  <button class="btn btn-primary btn-sm" onclick={run} disabled={busy}>
    {busy ? "Encrypting…" : "Encrypt"}
  </button>

  {#if err}<Alert kind="error"><span>{err}</span></Alert>{/if}

  {#if result}
    <div class="space-y-2">
      {#each outputs as out (out.label)}
        <div>
          <div class="flex items-center justify-between">
            <span class="text-xs uppercase text-base-content/60">{out.label}</span>
            <button class="btn btn-ghost btn-xs" onclick={() => void copy(out.value, out.label)}>Copy</button>
          </div>
          <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all whitespace-pre-wrap">{out.value}</pre>
        </div>
      {/each}
    </div>
  {/if}
</div>
