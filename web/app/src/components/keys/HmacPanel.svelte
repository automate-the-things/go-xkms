<script lang="ts">
  // HMAC panel: compute a MAC over a message with this symmetric key
  // (POST /keys/{id}/hmac), or check one (POST /keys/{id}/hmac/verify).
  import { textToB64, isB64 } from "$lib/b64.ts";
  import { hmac, hmacVerify } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import { can } from "$stores/session.svelte.ts";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
  }
  let { keyInfo }: Props = $props();

  // The tab opens with either permission; each action needs its own.
  const noSign = can("keys", "sign") ? null : "Your role does not hold the keys sign permission.";
  const noVerify = can("keys", "verify") ? null : "Your role does not hold the keys verify permission.";

  let message = $state("");
  let hash = $state("sha256");
  let mac = $state("");

  let busy = $state(false);
  let err = $state<string | null>(null);
  // Each answer carries the inputs the server judged; it shows only while
  // the form still holds them, so an edit hides it.
  let result = $state<{ message: string; hash: string; mac: string; key_version?: number } | null>(null);
  let verdict = $state<{ message: string; hash: string; mac: string; valid: boolean } | null>(null);
  // A response for an older request is dropped: only the latest one counts.
  let seq = 0;

  const shownResult = $derived(result !== null && result.message === message && result.hash === hash ? result : null);
  const shownVerdict = $derived(
    verdict !== null && verdict.message === message && verdict.hash === hash && verdict.mac === mac.trim()
      ? verdict
      : null,
  );

  async function generate(): Promise<void> {
    const mine = ++seq;
    const sent = { message, hash };
    busy = true;
    err = null;
    result = null;
    try {
      const r = await hmac(keyInfo, textToB64(sent.message), sent.hash);
      if (mine === seq) result = { ...sent, mac: r.mac, key_version: r.key_version };
    } catch (e) {
      if (mine === seq) err = e instanceof Error ? e.message : String(e);
    } finally {
      if (mine === seq) busy = false;
    }
  }

  async function verify(): Promise<void> {
    verdict = null;
    if (!isB64(mac)) {
      err = "MAC is not valid base64.";
      return;
    }
    const mine = ++seq;
    const sent = { message, hash, mac: mac.trim() };
    busy = true;
    err = null;
    try {
      const r = await hmacVerify(keyInfo, textToB64(sent.message), sent.mac, sent.hash);
      if (mine === seq) verdict = { ...sent, valid: r.valid };
    } catch (e) {
      if (mine === seq) err = e instanceof Error ? e.message : String(e);
    } finally {
      if (mine === seq) busy = false;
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
  <button
    class="btn btn-primary btn-sm"
    onclick={generate}
    disabled={busy || noSign !== null}
    title={noSign ?? undefined}
    aria-describedby={noSign !== null ? "hmac-no-sign" : undefined}>Generate MAC</button
  >
  {#if noSign}<p id="hmac-no-sign" class="text-xs text-base-content/60">{noSign}</p>{/if}
  {#if shownResult}
    <div>
      <div class="text-xs uppercase text-base-content/60 mb-1">
        MAC (base64, {shownResult.hash}{shownResult.key_version !== undefined ? `, key version ${shownResult.key_version}` : ""})
      </div>
      <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all whitespace-pre-wrap">{shownResult.mac}</pre>
    </div>
  {/if}

  <label class="form-control">
    <span class="label-text">MAC to check (base64)</span>
    <input class="input input-bordered input-sm font-mono text-xs" bind:value={mac} />
  </label>
  <button
    class="btn btn-sm"
    onclick={verify}
    disabled={busy || noVerify !== null}
    title={noVerify ?? undefined}
    aria-describedby={noVerify !== null ? "hmac-no-verify" : undefined}>Verify MAC</button
  >
  {#if noVerify}<p id="hmac-no-verify" class="text-xs text-base-content/60">{noVerify}</p>{/if}
  {#if shownVerdict}
    <Alert kind={shownVerdict.valid ? "success" : "error"}>
      <span>{shownVerdict.valid ? "MAC is valid." : "MAC is NOT valid."}</span>
    </Alert>
  {/if}

  {#if err}<Alert kind="error"><span>{err}</span></Alert>{/if}
</div>
