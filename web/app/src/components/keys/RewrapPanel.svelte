<script lang="ts">
  // Rewrap panel: open a ciphertext sealed under this key and seal it under a
  // target symmetric key (POST /keys/rewrap), all on the server, so the
  // plaintext never reaches the browser. The target defaults to this key,
  // which re-seals under its current version after a rotation.
  import { isB64 } from "$lib/b64.ts";
  import { isSymmetric } from "$lib/keyDetailTabs.ts";
  import {
    rewrap,
    sealedRecord,
    parseSealedRecord,
    hasCiphertext,
    tagSizeBytes,
    TAG_SIZE_ERROR,
    cipherModes,
    type Sealed,
  } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
    allKeys: KeyInfo[];
    /** The type of the backend that holds the key; the source modes follow it. */
    backendType?: string;
  }
  let { keyInfo, allKeys, backendType }: Props = $props();

  const modes = $derived(cipherModes(keyInfo, backendType));

  // A symmetric target only: rewrapped output must be something the console
  // can open again with Decrypt.
  // Lists from every backend are merged, so a key is its backend and ID.
  const ref = (k: KeyInfo): string => JSON.stringify([k.backend, k.key_id]);
  const targets = $derived([keyInfo, ...allKeys.filter((k) => isSymmetric(k) && ref(k) !== ref(keyInfo))]);

  let ciphertext = $state("");
  let nonce = $state("");
  let tag = $state("");
  let aad = $state("");
  // How the source was sealed: a CBC ciphertext opens only with its mode and
  // IV, and a GCM one sealed with a short tag only with its tag size.
  let mode = $state("");
  let iv = $state("");
  let tagSize = $state<number | undefined>(undefined);
  // Echoed unchanged from the seal: "random" for FIPS-only AES-GCM output.
  let gcmNonceMode = $state("");
  let keyVersion = $state("");
  // A sealed record (one JSON line, as Encrypt, Data keys, Rewrap and Batch
  // print it) fills every field the seal returned, the CBC padding included.
  let record = $state("");
  // Undefined until bound: the select then takes its first option, this key.
  let targetRef = $state<string | undefined>(undefined);

  let busy = $state(false);
  let err = $state<string | null>(null);
  let result = $state<Sealed | null>(null);

  const outputs = $derived.by((): Array<{ label: string; value: string }> => {
    if (result === null) return [];
    const fields: Array<[string, string | undefined]> = [
      ["Sealed record", sealedRecord(result)],
      ["Ciphertext", result.ciphertext],
      ["Nonce", result.nonce],
      ["Tag", result.tag],
      ["IV", result.iv],
      ["GCM nonce mode", result.gcm_nonce_mode],
      ["Key version", result.key_version?.toString()],
      ["Additional authenticated data", result.additional_data],
    ];
    return fields
      .filter((f): f is [string, string] => f[1] !== undefined && f[1] !== "")
      .map(([label, value]) => ({ label, value }));
  });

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
    mode = rec.mode ?? "";
    tagSize = rec.tag_size;
  }

  function invalid(): string | null {
    // An empty ciphertext is a sealed empty plaintext when a nonce or tag
    // authenticates it.
    if (!hasCiphertext({ ciphertext, nonce, tag })) return "Ciphertext is not valid base64.";
    if (nonce !== "" && !isB64(nonce)) return "Nonce is not valid base64.";
    if (tag !== "" && !isB64(tag)) return "Tag is not valid base64.";
    if (iv !== "" && !isB64(iv)) return "IV is not valid base64.";
    if (aad !== "" && !isB64(aad)) return "Additional authenticated data is not valid base64.";
    if (tagSizeBytes(tagSize) === null) return TAG_SIZE_ERROR;
    if (keyVersion.trim() !== "" && !/^[1-9][0-9]*$/.test(keyVersion.trim())) return "Key version is not a positive integer.";
    return null;
  }

  async function run(): Promise<void> {
    err = invalid();
    if (err !== null) return;
    const target = targets.find((k) => ref(k) === targetRef) ?? keyInfo;
    // The server seals for the target with the source's additional data, so
    // the saved record needs it to open the output.
    const sentAad = aad.trim();
    const sentTagSize = tagSizeBytes(tagSize) ?? undefined;
    busy = true;
    result = null;
    try {
      const resp = await rewrap(
        keyInfo,
        {
          ciphertext: ciphertext.trim(),
          ...(nonce !== "" ? { nonce: nonce.trim() } : {}),
          ...(tag !== "" ? { tag: tag.trim() } : {}),
          ...(mode !== "" ? { mode } : {}),
          ...(iv.trim() !== "" ? { iv: iv.trim() } : {}),
          ...(sentTagSize !== undefined ? { tag_size: sentTagSize } : {}),
          ...(sentAad !== "" ? { additional_data: sentAad } : {}),
          ...(gcmNonceMode.trim() !== "" ? { gcm_nonce_mode: gcmNonceMode.trim() } : {}),
          ...(keyVersion.trim() !== "" ? { key_version: Number(keyVersion.trim()) } : {}),
        },
        target,
      );
      result = { ...resp.wrapped, ...(sentAad !== "" ? { additional_data: sentAad } : {}) };
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-3">
  <p class="text-xs text-base-content/60">
    Opens a ciphertext sealed under this key and seals it under the target key,
    on the server. Pick this key to re-seal under its current version.
  </p>
  <label class="form-control">
    <span class="label-text">Ciphertext (base64)</span>
    <textarea class="textarea textarea-bordered font-mono text-xs" rows="3" bind:value={ciphertext}></textarea>
  </label>
  <div class="grid grid-cols-2 gap-3">
    <label class="form-control">
      <span class="label-text">Nonce (base64)</span>
      <input class="input input-bordered input-sm font-mono text-xs" bind:value={nonce} />
    </label>
    <label class="form-control">
      <span class="label-text">Tag (base64)</span>
      <input class="input input-bordered input-sm font-mono text-xs" bind:value={tag} />
    </label>
  </div>
  <label class="form-control">
    <span class="label-text">IV (base64, AES-CBC only)</span>
    <input class="input input-bordered input-sm font-mono text-xs" bind:value={iv} />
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
    <span class="label-text">Additional authenticated data (base64, optional)</span>
    <input class="input input-bordered input-sm font-mono text-xs" bind:value={aad} />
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
  <label class="form-control">
    <span class="label-text">Target key</span>
    <select class="select select-bordered select-sm" bind:value={targetRef}>
      {#each targets as k (ref(k))}
        <option value={ref(k)}>{k.key_id} on {k.backend}{ref(k) === ref(keyInfo) ? " (this key)" : ""}</option>
      {/each}
    </select>
  </label>
  <button class="btn btn-primary btn-sm" onclick={run} disabled={busy}>Rewrap</button>

  {#if err}<Alert kind="error"><span>{err}</span></Alert>{/if}

  {#if result}
    <div class="space-y-2">
      {#each outputs as out (out.label)}
        <div>
          <div class="text-xs uppercase text-base-content/60">{out.label}</div>
          <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all whitespace-pre-wrap">{out.value}</pre>
        </div>
      {/each}
    </div>
  {/if}
</div>
