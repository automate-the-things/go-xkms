<script lang="ts">
  // Data keys panel: generate a fresh data key sealed under this key
  // (POST /keys/{id}/data-key), or only its sealed copy
  // (POST /keys/{id}/wrapped-data-key) so the plaintext key stays on the
  // server until a holder of the key decrypts it.
  import { dataKey, sealedRecord, type Sealed } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
  }
  let { keyInfo }: Props = $props();

  let size = $state(32);
  let wrappedOnly = $state(false);

  let busy = $state(false);
  let err = $state<string | null>(null);
  let result = $state<{ plaintext?: string; wrapped: Sealed } | null>(null);

  const outputs = $derived.by((): Array<{ label: string; value: string }> => {
    if (result === null) return [];
    const fields: Array<[string, string | undefined]> = [
      ["Data key (plaintext)", result.plaintext],
      // The whole record: opening the sealed copy needs every field of it.
      ["Sealed record", sealedRecord(result.wrapped)],
      ["Sealed data key", result.wrapped.ciphertext],
      ["Nonce", result.wrapped.nonce],
      ["Tag", result.wrapped.tag],
      ["IV", result.wrapped.iv],
      ["GCM nonce mode", result.wrapped.gcm_nonce_mode],
      ["Key version", result.wrapped.key_version?.toString()],
    ];
    return fields
      .filter((f): f is [string, string] => f[1] !== undefined && f[1] !== "")
      .map(([label, value]) => ({ label, value }));
  });

  async function run(): Promise<void> {
    busy = true;
    err = null;
    result = null;
    try {
      result = await dataKey(keyInfo, Number(size), wrappedOnly);
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-3">
  <p class="text-xs text-base-content/60">
    Envelope encryption: encrypt data locally with the data key, keep only the
    sealed copy, and ask this key to open it when the data is needed again.
  </p>
  <label class="form-control">
    <span class="label-text">Size (bytes)</span>
    <select class="select select-bordered select-sm" bind:value={size}>
      <option value={16}>16</option>
      <option value={24}>24</option>
      <option value={32}>32</option>
    </select>
  </label>
  <label class="label cursor-pointer justify-start gap-2">
    <input type="checkbox" class="checkbox checkbox-sm" bind:checked={wrappedOnly} />
    <span class="label-text">Sealed copy only (the server never returns the plaintext key)</span>
  </label>
  <button class="btn btn-primary btn-sm" onclick={run} disabled={busy}>Generate data key</button>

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
