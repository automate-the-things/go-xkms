<script lang="ts">
  // HMAC panel: compute a MAC over a message with this symmetric key
  // (POST /keys/{id}/hmac), or check one (POST /keys/{id}/hmac/verify).
  import { textToB64, isB64 } from "$lib/b64.ts";
  import { hmac, hmacVerify } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
  }
  let { keyInfo }: Props = $props();

  let message = $state("");
  let hash = $state("sha256");
  let mac = $state("");

  let busy = $state(false);
  let err = $state<string | null>(null);
  let result = $state<{ mac: string; hash: string; key_version?: number } | null>(null);
  let valid = $state<boolean | null>(null);

  async function generate(): Promise<void> {
    busy = true;
    err = null;
    result = null;
    try {
      result = await hmac(keyInfo, textToB64(message), hash);
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  async function verify(): Promise<void> {
    valid = null;
    if (!isB64(mac)) {
      err = "MAC is not valid base64.";
      return;
    }
    busy = true;
    err = null;
    try {
      valid = (await hmacVerify(keyInfo, textToB64(message), mac.trim(), hash)).valid;
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-3">
  <p class="text-xs text-base-content/60">
    A keyed MAC computed on the server; the key bytes never leave it.
  </p>
  <label class="form-control">
    <span class="label-text">Message</span>
    <textarea class="textarea textarea-bordered" rows="3" bind:value={message}></textarea>
  </label>
  <label class="form-control">
    <span class="label-text">Hash</span>
    <select class="select select-bordered select-sm" bind:value={hash}>
      <option>sha256</option><option>sha384</option><option>sha512</option>
    </select>
  </label>
  <button class="btn btn-primary btn-sm" onclick={generate} disabled={busy}>Generate MAC</button>
  {#if result}
    <div>
      <div class="text-xs uppercase text-base-content/60 mb-1">
        MAC (base64, {result.hash}{result.key_version !== undefined ? `, key version ${result.key_version}` : ""})
      </div>
      <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all whitespace-pre-wrap">{result.mac}</pre>
    </div>
  {/if}

  <label class="form-control">
    <span class="label-text">MAC to check (base64)</span>
    <input class="input input-bordered input-sm font-mono text-xs" bind:value={mac} />
  </label>
  <button class="btn btn-sm" onclick={verify} disabled={busy}>Verify MAC</button>
  {#if valid !== null}
    <Alert kind={valid ? "success" : "error"}><span>{valid ? "MAC is valid." : "MAC is NOT valid."}</span></Alert>
  {/if}

  {#if err}<Alert kind="error"><span>{err}</span></Alert>{/if}
</div>
