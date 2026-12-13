<script lang="ts">
  // Rewrap panel: open a ciphertext sealed under this key and seal it under a
  // target symmetric key (POST /keys/rewrap), all on the server, so the
  // plaintext never reaches the browser. The target defaults to this key,
  // which re-seals under its current version after a rotation.
  import { isB64 } from "$lib/b64.ts";
  import { isSymmetric } from "$lib/keyDetailTabs.ts";
  import { rewrap, sealedRecord, type Sealed } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
    allKeys: KeyInfo[];
  }
  let { keyInfo, allKeys }: Props = $props();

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

  function invalid(): string | null {
    if (!isB64(ciphertext)) return "Ciphertext is not valid base64.";
    if (nonce !== "" && !isB64(nonce)) return "Nonce is not valid base64.";
    if (tag !== "" && !isB64(tag)) return "Tag is not valid base64.";
    if (iv !== "" && !isB64(iv)) return "IV is not valid base64.";
    if (aad !== "" && !isB64(aad)) return "Additional authenticated data is not valid base64.";
    if (tagSize !== undefined && tagSize !== null && (!Number.isInteger(Number(tagSize)) || Number(tagSize) < 1))
      return "Tag size is not a positive integer.";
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
          ...(tagSize !== undefined && tagSize !== null ? { tag_size: Number(tagSize) } : {}),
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
        <option value="">Backend default</option>
        <option value="gcm">gcm</option>
        <option value="cbc">cbc</option>
        <option value="ctr">ctr</option>
      </select>
    </label>
    <label class="form-control">
      <span class="label-text">Tag size (bits)</span>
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
