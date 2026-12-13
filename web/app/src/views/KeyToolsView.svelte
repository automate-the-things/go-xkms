<script lang="ts">
  // Random and hash tools in the Keys place: random bytes from the server's
  // CSPRNG (POST /random) and a digest of text (POST /hash). Neither uses a
  // key; both need the keys verify permission the routes check.
  import PageHeader from "$components/PageHeader.svelte";
  import Alert from "$components/Alert.svelte";
  import { textToB64 } from "$lib/b64.ts";
  import { random, digest, MAX_RANDOM_BYTES } from "$lib/keyCrypto.ts";

  let length = $state(32);
  let randomBusy = $state(false);
  let randomErr = $state<string | null>(null);
  let randomOut = $state<string | null>(null);

  let data = $state("");
  let hash = $state("sha256");
  let hashBusy = $state(false);
  let hashErr = $state<string | null>(null);
  // The digest is kept with the data and hash it was computed for, and shown
  // only while the form still holds both: an edit after hashing (or during a
  // slow request) must not leave a digest beside data it does not describe.
  let hashOut = $state<{ digest: string; hash: string; data: string; algorithm: string } | null>(null);
  const shownHash = $derived(hashOut !== null && hashOut.data === data && hashOut.algorithm === hash ? hashOut : null);

  async function generate(): Promise<void> {
    randomOut = null;
    const n = Number(length);
    if (!Number.isInteger(n) || n < 1 || n > MAX_RANDOM_BYTES) {
      randomErr = `Length must be 1 to ${MAX_RANDOM_BYTES} bytes.`;
      return;
    }
    randomBusy = true;
    randomErr = null;
    try {
      randomOut = (await random(n)).random;
    } catch (e) {
      randomErr = e instanceof Error ? e.message : String(e);
    } finally {
      randomBusy = false;
    }
  }

  async function runHash(): Promise<void> {
    hashBusy = true;
    hashErr = null;
    hashOut = null;
    const sentData = data;
    const sentHash = hash;
    try {
      const out = await digest(textToB64(sentData), sentHash);
      hashOut = { digest: out.digest, hash: out.hash, data: sentData, algorithm: sentHash };
    } catch (e) {
      hashErr = e instanceof Error ? e.message : String(e);
    } finally {
      hashBusy = false;
    }
  }
</script>

<PageHeader title="Random and hash" subtitle="Random bytes and digests computed on the server" />

<div class="grid gap-6 lg:grid-cols-2">
  <section class="card bg-base-100 border border-base-300" aria-labelledby="random-title">
    <div class="card-body space-y-3">
      <h2 id="random-title" class="font-semibold">Random bytes</h2>
      <label class="form-control">
        <span class="label-text">Length (bytes)</span>
        <input type="number" min="1" max={MAX_RANDOM_BYTES} class="input input-bordered input-sm" bind:value={length} />
      </label>
      <button class="btn btn-primary btn-sm w-fit" onclick={generate} disabled={randomBusy}>Generate random bytes</button>
      {#if randomErr}<Alert kind="error"><span>{randomErr}</span></Alert>{/if}
      {#if randomOut !== null}
        <div>
          <div class="text-xs uppercase text-base-content/60 mb-1">Random (base64)</div>
          <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all whitespace-pre-wrap">{randomOut}</pre>
        </div>
      {/if}
    </div>
  </section>

  <section class="card bg-base-100 border border-base-300" aria-labelledby="hash-title">
    <div class="card-body space-y-3">
      <h2 id="hash-title" class="font-semibold">Digest</h2>
      <label class="form-control">
        <span class="label-text">Data</span>
        <textarea class="textarea textarea-bordered" rows="3" bind:value={data}></textarea>
      </label>
      <label class="form-control">
        <span class="label-text">Hash</span>
        <select class="select select-bordered select-sm" bind:value={hash}>
          <option>sha256</option><option>sha384</option><option>sha512</option>
        </select>
      </label>
      <button class="btn btn-primary btn-sm w-fit" onclick={runHash} disabled={hashBusy}>Hash</button>
      {#if hashErr}<Alert kind="error"><span>{hashErr}</span></Alert>{/if}
      {#if shownHash !== null}
        <div>
          <div class="text-xs uppercase text-base-content/60 mb-1">Digest (base64, {shownHash.hash})</div>
          <pre class="bg-base-200 rounded p-2 text-xs overflow-x-auto break-all whitespace-pre-wrap">{shownHash.digest}</pre>
        </div>
      {/if}
    </div>
  </section>
</div>
