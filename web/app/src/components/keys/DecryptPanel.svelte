<script lang="ts">
  // Decrypt panel — the inverse of EncryptPanel. Only symmetric keys reach
  // here: RSA decryption has no REST verb (encrypt-asym is one-way by design;
  // the private half is used through unwrap, which is attested and audited).
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { b64ToUtf8, isB64, b64Bytes } from "$lib/b64.ts";
  import {
    parseSealedRecord,
    hasCiphertext,
    tagSizeBytes,
    TAG_SIZE_ERROR,
    cipherModes,
    isAuthenticatedMode,
    CBC_UNAUTHENTICATED,
  } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
    /** The type of the backend that holds the key; the modes it runs follow it. */
    backendType?: string;
  }
  let { keyInfo, backendType }: Props = $props();

  const modes = $derived(cipherModes(keyInfo, backendType));

  let ciphertext = $state("");
  let nonce = $state("");
  let tag = $state("");
  let aad = $state("");
  let mode = $state("");
  let tagSize = $state<number | undefined>(undefined);
  let iv = $state("");
  // Echoed unchanged from the seal: "random" for FIPS-only AES-GCM output.
  let gcmNonceMode = $state("");
  let keyVersion = $state("");
  // A sealed record (one JSON line, as Encrypt, Data keys, Rewrap and Batch
  // print it) fills every field the seal returned.
  let record = $state("");

  function loadRecord(): void {
    const rec = parseSealedRecord(record.trim());
    if (rec === null) {
      err = "Not a sealed record.";
      return;
    }
    err = null;
    ciphertext = rec.ciphertext;
    nonce = rec.nonce ?? "";
    tag = rec.tag ?? "";
    iv = rec.iv ?? "";
    aad = rec.additional_data ?? "";
    gcmNonceMode = rec.gcm_nonce_mode ?? "";
    keyVersion = rec.key_version !== undefined ? String(rec.key_version) : "";
    // The record names its mode: an IV alone cannot tell padded CBC from
    // unpadded. A record from before it did and with an IV is CBC.
    mode = rec.mode ?? (iv !== "" ? "cbc" : "");
    tagSize = rec.tag_size;
  }

  let busy = $state(false);
  let err = $state<string | null>(null);
  let plaintextB64 = $state<string | null>(null);
  let showAsText = $state(true);

  // decoded renders the plaintext as text only when UTF-8 decoding keeps
  // every byte; binary output (a data key) stays base64, for the view and
  // for Copy, so it is never silently changed.
  const decoded = $derived(plaintextB64 === null ? null : b64ToUtf8(plaintextB64));

  async function run(): Promise<void> {
    for (const [label, value] of [
      ["Ciphertext", ciphertext],
      ["Nonce", nonce],
      ["Tag", tag],
      ["Additional authenticated data", aad],
      ["IV", iv],
    ] as const) {
      if (value !== "" && !isB64(value)) {
        err = `${label} is not valid base64.`;
        return;
      }
    }
    if (keyVersion.trim() !== "" && !/^[1-9][0-9]*$/.test(keyVersion.trim())) {
      err = "Key version is not a positive integer.";
      return;
    }
    // An empty ciphertext with its nonce or tag is a sealed empty plaintext.
    if (!hasCiphertext({ ciphertext, nonce, tag })) {
      err = "Ciphertext is required.";
      return;
    }
    const sentTagSize = tagSizeBytes(tagSize);
    if (sentTagSize === null) {
      err = TAG_SIZE_ERROR;
      return;
    }

    busy = true;
    err = null;
    plaintextB64 = null;
    try {
      const resp = await getSDKClient().keys.decrypt(keyInfo.key_id, {
        backend: keyInfo.backend,
        ciphertext: ciphertext.trim(),
        ...(nonce !== "" ? { nonce: nonce.trim() } : {}),
        ...(tag !== "" ? { tag: tag.trim() } : {}),
        ...(aad !== "" ? { additional_data: aad.trim() } : {}),
        ...(mode !== "" ? { mode } : {}),
        ...(sentTagSize !== undefined ? { tag_size: sentTagSize } : {}),
        ...(iv !== "" ? { iv: iv.trim() } : {}),
        ...(gcmNonceMode.trim() !== "" ? { gcm_nonce_mode: gcmNonceMode.trim() } : {}),
        ...(keyVersion.trim() !== "" ? { key_version: Number(keyVersion.trim()) } : {}),
      });
      plaintextB64 = resp.plaintext;
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function copy(): Promise<void> {
    if (plaintextB64 === null) return;
    try {
      await navigator.clipboard.writeText(showAsText && decoded !== null ? decoded : plaintextB64);
      showToast("success", "Plaintext copied.");
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    }
  }
</script>

<div class="space-y-3">
  <p class="text-xs text-base-content/60">
    {#if isAuthenticatedMode(mode)}
      AEAD decryption on the server. Authentication is part of the operation: a
      wrong tag, nonce, or additional data fails the request rather than
      returning garbage plaintext.
    {:else}
      AES-CBC decryption on the server, which authenticates nothing.
    {/if}
  </p>
  {#if !isAuthenticatedMode(mode)}
    <Alert kind="warning"><span>{CBC_UNAUTHENTICATED}</span></Alert>
  {/if}

  <label class="form-control">
    <span class="label-text">Ciphertext (base64)</span>
    <textarea class="textarea textarea-bordered font-mono text-xs" rows="3" bind:value={ciphertext}></textarea>
    {#if ciphertext !== "" && !isB64(ciphertext)}
      <span class="label-text-alt text-wax-text">not valid base64</span>
    {/if}
  </label>

  <div class="grid grid-cols-2 gap-3">
    <label class="form-control">
      <span class="label-text">Nonce (base64)</span>
      <input class="input input-bordered input-sm font-mono text-xs" bind:value={nonce} />
      {#if nonce !== "" && isB64(nonce)}
        <span class="label-text-alt">{b64Bytes(nonce)} bytes</span>
      {/if}
    </label>
    <label class="form-control">
      <span class="label-text">Tag (base64)</span>
      <input class="input input-bordered input-sm font-mono text-xs" bind:value={tag} />
      {#if tag !== "" && isB64(tag)}
        <span class="label-text-alt">{b64Bytes(tag)} bytes</span>
      {/if}
    </label>
  </div>

  <label class="form-control">
    <span class="label-text">Additional authenticated data (base64, optional)</span>
    <input class="input input-bordered input-sm font-mono text-xs" bind:value={aad} />
  </label>

  <div class="grid grid-cols-2 gap-3">
    <label class="form-control">
      <span class="label-text">Mode</span>
      <select class="select select-bordered select-sm" bind:value={mode}>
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
    <span class="label-text">IV (base64, AES-CBC only)</span>
    <input class="input input-bordered input-sm font-mono text-xs" bind:value={iv} />
  </label>

  <div class="grid grid-cols-2 gap-3">
    <label class="form-control">
      <span class="label-text">GCM nonce mode (as sealed, optional)</span>
      <input class="input input-bordered input-sm font-mono text-xs" bind:value={gcmNonceMode} />
    </label>
    <label class="form-control">
      <span class="label-text">Key version (optional)</span>
      <input class="input input-bordered input-sm font-mono text-xs" inputmode="numeric" bind:value={keyVersion} />
    </label>
  </div>

  <label class="form-control">
    <span class="label-text">Sealed record (optional)</span>
    <textarea
      class="textarea textarea-bordered font-mono text-xs"
      rows="2"
      placeholder={'{"ciphertext":"…","nonce":"…","tag":"…"}'}
      bind:value={record}
    ></textarea>
  </label>
  <button class="btn btn-ghost btn-xs" onclick={loadRecord} disabled={record.trim() === ""}>Load record</button>

  <button class="btn btn-primary btn-sm" onclick={run} disabled={busy}>
    {busy ? "Decrypting…" : "Decrypt"}
  </button>

  {#if err}<Alert kind="error"><span>{err}</span></Alert>{/if}

  {#if plaintextB64 !== null}
    <div>
      <div class="flex items-center justify-between mb-1">
        <span class="text-xs uppercase text-base-content/60">Plaintext</span>
        <div class="flex gap-1">
          {#if decoded !== null}
            <button class="btn btn-ghost btn-xs" onclick={() => (showAsText = !showAsText)}>
              {showAsText ? "Show base64" : "Show text"}
            </button>
          {/if}
          <button class="btn btn-ghost btn-xs" onclick={copy}>Copy</button>
        </div>
      </div>
      <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all whitespace-pre-wrap">{showAsText && decoded !== null ? decoded : plaintextB64}</pre>
    </div>
  {/if}
</div>
