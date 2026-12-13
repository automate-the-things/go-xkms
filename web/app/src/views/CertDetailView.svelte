<script lang="ts">
  import Alert from "$components/Alert.svelte";
  import Modal from "$components/Modal.svelte";
  import { can } from "$stores/session.svelte.ts";
  import FingerprintGlyph from "$components/FingerprintGlyph.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import { downloadText } from "$lib/pem.ts";
  import { certExpiry } from "$lib/certExpiry.ts";
  import { certTabs, certTabPath, chainEntries, formatCertDate, type CertTab } from "$lib/certDetail.ts";
  import { findCertBackend } from "$lib/certList.ts";
  import { keyDetailPath } from "$lib/keyDetailTabs.ts";
  import type { CertificateInfo } from "@go-xkms/sdk";

  interface Props {
    id: string;
    tab?: string;
    /** Backend that holds the certificate (from ?backend=); else the first that does. */
    backendId?: string;
  }
  let { id, tab = "overview", backendId = "" }: Props = $props();

  const active = $derived<CertTab>(certTabs.some((t) => t.id === tab) ? (tab as CertTab) : "overview");

  let info = $state<CertificateInfo | null>(null);
  let listed = $state<CertificateInfo[]>([]);
  let certPem = $state("");
  let chain = $state<string[]>([]);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let bundleBusy = $state(false);
  let tabEls = $state<HTMLAnchorElement[]>([]);
  let showDelete = $state(false);
  let typed = $state("");
  let deleteBusy = $state(false);
  let deleteError = $state<string | null>(null);
  let backend = $state("");
  // DELETE /api/v1/certs/{id} requires certs:revoke.
  const canDelete = $derived(can("certs", "revoke"));

  const entries = $derived(chainEntries(chain, listed));
  const expiry = $derived(certExpiry(info?.not_after));

  // findBackend returns the backend holding the certificate with that backend's
  // certificates: the named backend when the route gives one.
  function findBackend(certId: string, named: string): Promise<{ backend: string; certs: CertificateInfo[] } | null> {
    return findCertBackend(getSDKClient(), certId, named || undefined);
  }

  async function load(certId: string, named: string): Promise<void> {
    loading = true;
    error = null;
    info = null;
    certPem = "";
    chain = [];
    listed = [];
    backend = "";
    let found: Awaited<ReturnType<typeof findBackend>>;
    try {
      found = await findBackend(certId, named);
    } catch (e) {
      if (certId !== id || named !== backendId) return;
      const msg = e instanceof Error ? e.message : String(e);
      error = `Could not load certificate ${certId}: ${msg}. Check the id and try again.`;
      loading = false;
      return;
    }
    if (certId !== id || named !== backendId) return;
    if (found === null) {
      error = named
        ? `Could not load certificate ${certId}: backend ${named} does not hold it. Check the id and try again.`
        : `Could not load certificate ${certId}: no backend holds it. Check the id and try again.`;
      loading = false;
      return;
    }
    backend = found.backend;
    listed = found.certs;
    info = listed.find((c) => c.key_id === certId) ?? null;
    const client = getSDKClient();
    const [got, ch] = await Promise.allSettled([
      client.certs.get(certId, found.backend),
      client.certs.getChain(certId, found.backend),
    ]);
    if (certId !== id || named !== backendId) return;
    if (got.status === "fulfilled") {
      certPem = got.value.certificate_pem;
    } else {
      const msg = got.reason instanceof Error ? got.reason.message : String(got.reason);
      error = `Could not load certificate ${certId}: ${msg}. Check the id and try again.`;
    }
    // The chain is optional: a certificate without one shows an empty Chain tab.
    chain = ch.status === "fulfilled" ? ch.value.cert_chain_pem : [];
    loading = false;
  }

  $effect(() => {
    void load(id, backendId);
  });

  function onTabKey(e: KeyboardEvent): void {
    const i = certTabs.findIndex((t) => t.id === active);
    let next = -1;
    if (e.key === "ArrowRight") next = (i + 1) % certTabs.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + certTabs.length) % certTabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = certTabs.length - 1;
    if (next < 0) return;
    e.preventDefault();
    const target = certTabs[next]!;
    navigateTo(certTabPath(id, target.id, backendId || backend));
    tabEls[next]?.focus();
  }

  function openDelete(): void {
    typed = "";
    deleteError = null;
    showDelete = true;
  }

  async function confirmDelete(): Promise<void> {
    if (typed !== id || !canDelete || !backend) return;
    deleteBusy = true;
    deleteError = null;
    try {
      await getSDKClient().certs.delete(id, backend);
      showDelete = false;
      showToast("success", `Deleted certificate ${id}.`);
      navigateTo("/certs");
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      deleteError = `Could not delete certificate ${id}: ${msg}. Try again.`;
    } finally {
      deleteBusy = false;
    }
  }

  async function copyPem(): Promise<void> {
    try {
      await navigator.clipboard.writeText(certPem);
      showToast("success", "Copied PEM.");
    } catch {
      showToast("warning", "Could not copy the PEM: the clipboard is unavailable. Use Download PEM instead.");
    }
  }

  function downloadPem(): void {
    downloadText(`${id}.pem`, certPem);
    showToast("success", "Downloaded PEM.");
  }

  async function downloadBundle(): Promise<void> {
    if (!backend) return;
    bundleBusy = true;
    try {
      const b = await getSDKClient().certs.tlsBundle(id, backend);
      const text = [b.certificate_pem, ...(b.chain_pem ?? [])].join("\n") + "\n";
      downloadText(`${id}-bundle.pem`, text);
      showToast("success", "Downloaded TLS bundle.");
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      showToast("error", `Could not download the TLS bundle: ${msg}. Try again.`);
    } finally {
      bundleBusy = false;
    }
  }
</script>

<div class="mb-4 flex items-end justify-between gap-4">
  <div>
    <a href="#/certs" class="text-sm text-base-content/70 hover:underline">Certificates</a>
    <h1 class="text-2xl font-semibold font-id break-all">{id}</h1>
  </div>
  {#if canDelete}
    <button class="btn btn-sm btn-outline btn-error" onclick={openDelete}>Delete</button>
  {:else}
    <p class="text-sm text-base-content/70">You cannot delete certificates with your role.</p>
  {/if}
</div>

<Modal open={showDelete} onClose={() => (showDelete = false)} labelledby="delete-cert-title">
  <h3 id="delete-cert-title" class="text-lg font-semibold mb-2">Delete certificate</h3>
  <p class="text-sm mb-4">
    This deletes certificate <span class="font-id">{id}</span> from the certificate store. The key
    <span class="font-id">{id}</span> is kept.
  </p>
  {#if deleteError}<Alert kind="error" class="mb-3"><span>{deleteError}</span></Alert>{/if}
  <label class="block text-sm mb-1" for="delete-cert-confirm">Type {id} to confirm</label>
  <input id="delete-cert-confirm" class="input input-bordered w-full mb-4" autocomplete="off" bind:value={typed} />
  <div class="flex justify-end gap-2">
    <button class="btn btn-sm btn-ghost" onclick={() => (showDelete = false)}>Cancel</button>
    <button class="btn btn-sm btn-error" disabled={typed !== id || deleteBusy || !backend} onclick={confirmDelete}>Delete</button>
  </div>
</Modal>

<div role="tablist" aria-label="Certificate" class="flex gap-6 border-b border-base-300 mb-6">
  {#each certTabs as t, i (t.id)}
    <a
      bind:this={tabEls[i]}
      role="tab"
      id={`cert-tab-${t.id}`}
      href={`#${certTabPath(id, t.id, backendId || backend)}`}
      aria-selected={active === t.id}
      aria-controls="cert-tabpanel"
      tabindex={active === t.id ? 0 : -1}
      onkeydown={onTabKey}
      class="-mb-px pb-2 border-b-2 {active === t.id
        ? 'border-current font-medium'
        : 'border-transparent text-base-content/70 hover:text-base-content'}">{t.label}</a
    >
  {/each}
</div>

<div id="cert-tabpanel" role="tabpanel" aria-labelledby={`cert-tab-${active}`} tabindex="0">
  {#if loading}
    <div class="flex justify-center py-12"><span class="loading loading-spinner loading-lg"></span></div>
  {:else}
    {#if error}<Alert kind="error" class="mb-4"><span>{error}</span></Alert>{/if}

    {#if active === "overview"}
      <dl class="grid grid-cols-[max-content_1fr] gap-x-8 gap-y-2 text-sm max-w-3xl">
        <dt class="text-base-content/70">Subject</dt><dd>{info?.subject ?? "Not reported"}</dd>
        <dt class="text-base-content/70">Issuer</dt><dd>{info?.issuer ?? "Not reported"}</dd>
        <dt class="text-base-content/70">Serial</dt><dd class="font-id">{info?.serial_number ?? "Not reported"}</dd>
        <dt class="text-base-content/70">Valid from</dt><dd>{formatCertDate(info?.not_before)}</dd>
        <dt class="text-base-content/70">Valid until</dt><dd>{formatCertDate(info?.not_after)}</dd>
        <dt class="text-base-content/70">State</dt><dd><span class={expiry.textClass}>{expiry.label}</span></dd>
        <dt class="text-base-content/70">Key usage</dt><dd class="text-base-content/70">Not reported by the server</dd>
        <dt class="text-base-content/70">Subject alternative names</dt><dd class="text-base-content/70">Not reported by the server</dd>
        <dt class="text-base-content/70">Key</dt>
        <dd class="flex items-center gap-2">
          <FingerprintGlyph fingerprint={id} />
          <a href={`#${keyDetailPath(id, undefined, undefined, backendId || backend || undefined)}`} aria-label={`Open key ${id}`} class="font-id break-all underline"
            >{id}</a
          >
        </dd>
      </dl>
    {:else if active === "chain"}
      {#if entries.length === 0}
        <p class="text-sm text-base-content/70">No chain is stored for this certificate.</p>
      {:else}
        <ol class="space-y-3 text-sm max-w-3xl">
          {#each entries as e, i (i)}
            <li class="border-b border-base-300 pb-3">
              <div class="text-base-content/70">{i === 0 ? "Certificate 1 (leaf)" : `Certificate ${i + 1}`}</div>
              {#if e.info}
                <div class="font-medium">{e.info.subject ?? "Subject not reported"}</div>
                <div>Valid from {formatCertDate(e.info.not_before)} until {formatCertDate(e.info.not_after)}</div>
              {:else}
                <div>Subject not available: this certificate is not stored on its own.</div>
              {/if}
            </li>
          {/each}
        </ol>
      {/if}
    {:else}
      <div class="flex flex-wrap gap-2 mb-4">
        <button class="btn btn-sm" onclick={copyPem} disabled={!certPem}>Copy PEM</button>
        <button class="btn btn-sm" onclick={downloadPem} disabled={!certPem}>Download PEM</button>
        <button class="btn btn-sm" onclick={downloadBundle} disabled={bundleBusy || !backend}>Download TLS bundle</button>
      </div>
      {#if certPem}
        <pre class="bg-base-200 rounded p-3 text-xs overflow-x-auto max-w-3xl">{certPem}</pre>
      {/if}
    {/if}
  {/if}
</div>
