<script lang="ts">
  // Batch panel: encrypt or decrypt many items with this key in one request
  // (POST /keys/{id}/encrypt-batch, /decrypt-batch). One line is one item;
  // one failed item fails only itself. An encrypt result prints as its whole
  // sealed record, one JSON line (gcm_nonce_mode and key_version included),
  // the form a decrypt line takes; ciphertext.nonce.tag is read too.
  import { textToB64, isB64, b64ToBytes } from "$lib/b64.ts";
  import {
    encryptBatch,
    decryptBatch,
    parseSealedRecord,
    sealedRecord,
    batchDecryptRefusal,
    type DecryptItem,
  } from "$lib/keyCrypto.ts";
  import Alert from "$components/Alert.svelte";
  import { can } from "$stores/session.svelte.ts";
  import type { KeyInfo } from "@go-xkms/sdk";

  interface Props {
    keyInfo: KeyInfo;
  }
  let { keyInfo }: Props = $props();

  // The tab opens with either permission; each direction needs its own, and
  // the form starts on one the role holds.
  const mayEncrypt = can("keys", "encrypt");
  const mayDecrypt = can("keys", "decrypt");
  const unavailable = [
    ...(mayEncrypt ? [] : ["Encrypt is unavailable: your role does not hold the keys encrypt permission."]),
    ...(mayDecrypt ? [] : ["Decrypt is unavailable: your role does not hold the keys decrypt permission."]),
  ];
  let direction = $state<"encrypt" | "decrypt">(mayEncrypt || !mayDecrypt ? "encrypt" : "decrypt");
  let input = $state("");

  let busy = $state(false);
  let err = $state<string | null>(null);
  let results = $state<Array<{ ok: boolean; text: string }>>([]);

  // plaintextLines keeps every byte of each line, blank ones too, so result
  // i is line i; only one trailing line separator ends the input.
  function plaintextLines(): string[] {
    if (input === "") return [];
    const ls = input.split("\n");
    if (ls.at(-1) === "") ls.pop();
    return ls;
  }

  // ciphertextLines trims each line and drops blank ones: base64 and JSON
  // ignore surrounding whitespace, so normalizing them loses nothing.
  function ciphertextLines(): string[] {
    return input
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l !== "");
  }

  // parseDecrypt reads sealed record lines (or ciphertext.nonce.tag); the
  // error names the first bad line so nothing is sent while any is malformed.
  function parseDecrypt(ls: string[]): DecryptItem[] | string {
    const items: DecryptItem[] = [];
    for (const [i, l] of ls.entries()) {
      if (l.startsWith("{")) {
        const rec = parseSealedRecord(l);
        if (rec === null) return `Line ${i + 1}: not a sealed record.`;
        const refused = batchDecryptRefusal(rec);
        if (refused !== null) return `Line ${i + 1}: ${refused}`;
        items.push({
          ciphertext: rec.ciphertext,
          ...(rec.nonce ? { nonce: rec.nonce } : {}),
          ...(rec.tag ? { tag: rec.tag } : {}),
          ...(rec.gcm_nonce_mode ? { gcm_nonce_mode: rec.gcm_nonce_mode } : {}),
          ...(rec.key_version ? { key_version: rec.key_version } : {}),
          ...(rec.additional_data ? { additional_data: rec.additional_data } : {}),
        });
        continue;
      }
      const [ciphertext, nonce, tag, ...rest] = l.split(".");
      const ok =
        rest.length === 0 &&
        ciphertext !== undefined &&
        isB64(ciphertext) &&
        nonce !== undefined &&
        tag !== undefined &&
        (nonce === "" || isB64(nonce)) &&
        (tag === "" || isB64(tag));
      if (!ok) return `Line ${i + 1}: give a sealed record or ciphertext.nonce.tag, each base64.`;
      items.push({ ciphertext, ...(nonce !== "" ? { nonce } : {}), ...(tag !== "" ? { tag } : {}) });
    }
    return items;
  }

  // Show text when the plaintext is UTF-8, else its base64.
  function shown(b64: string): string {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(b64ToBytes(b64));
    } catch {
      return `${b64} (base64)`;
    }
  }

  async function run(): Promise<void> {
    err = null;
    results = [];
    const ls = direction === "encrypt" ? plaintextLines() : ciphertextLines();
    if (ls.length === 0) {
      err = "Give at least one item.";
      return;
    }
    let decryptItems: DecryptItem[] = [];
    if (direction === "decrypt") {
      const parsed = parseDecrypt(ls);
      if (typeof parsed === "string") {
        err = parsed;
        return;
      }
      decryptItems = parsed;
    }
    busy = true;
    try {
      if (direction === "encrypt") {
        const resp = await encryptBatch(keyInfo, ls.map((l) => ({ plaintext: textToB64(l) })));
        results = resp.results.map((r) =>
          r.result
            ? { ok: true, text: sealedRecord(r.result) }
            : { ok: false, text: `error: ${r.error ?? "no result"}` },
        );
      } else {
        const resp = await decryptBatch(keyInfo, decryptItems);
        // Success is the absence of an error: Go omits an empty plaintext
        // (DecryptBatchResult tags it omitempty), as a blank line decrypts.
        results = resp.results.map((r) =>
          r.error !== undefined && r.error !== ""
            ? { ok: false, text: `error: ${r.error}` }
            : { ok: true, text: shown(r.plaintext ?? "") },
        );
      }
    } catch (e) {
      err = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="space-y-3">
  <label class="form-control">
    <span class="label-text">Direction</span>
    <select class="select select-bordered select-sm" bind:value={direction}>
      <option value="encrypt" disabled={!mayEncrypt}>Encrypt each line of text</option>
      <option value="decrypt" disabled={!mayDecrypt}>Decrypt each sealed record line</option>
    </select>
  </label>
  {#each unavailable as why (why)}<p class="text-xs text-base-content/60">{why}</p>{/each}
  <label class="form-control">
    <span class="label-text">Items, one per line</span>
    <textarea class="textarea textarea-bordered font-mono text-xs" rows="5" bind:value={input}></textarea>
  </label>
  <button
    class="btn btn-primary btn-sm"
    onclick={run}
    disabled={busy || (direction === "encrypt" ? !mayEncrypt : !mayDecrypt)}>Run batch</button
  >

  {#if err}<Alert kind="error"><span>{err}</span></Alert>{/if}

  {#if results.length > 0}
    <ol class="list-decimal pl-6 space-y-1 text-xs font-mono break-all">
      {#each results as r, i (i)}
        <li class:text-wax-text={!r.ok}>
          {#if r.ok && r.text === ""}<span class="text-base-content/60">(empty)</span>{:else}{r.text}{/if}
        </li>
      {/each}
    </ol>
  {/if}
</div>
