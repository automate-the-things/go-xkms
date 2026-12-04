<script lang="ts">
  import PageHeader from "$components/PageHeader.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import Alert from "$components/Alert.svelte";
  import EmptyState from "$components/EmptyState.svelte";
  import { can } from "$stores/session.svelte.ts";
  import { expiryState, nextExpiryChange, sha256Fingerprint } from "$lib/caCert.ts";

  const MAX_TIMER_MS = 2_147_483_647;
  import {
    decodePEM,
    encodePEM,
    downloadText,
    REVOCATION_REASONS,
    reasonLabel,
  } from "$lib/pem.ts";
  import { XkmsApiError } from "@go-xkms/sdk";
  import type {
    GetCACertificateResponse,
    IssueCertificateResponse,
    SignCSRResponse,
    IsRevokedResponse,
  } from "@go-xkms/sdk";

  const canRead = $derived(can("certs", "read"));
  const canIssue = $derived(can("certs", "issue"));
  const ISSUE_REASON = "Your role cannot issue certificates. Ask an administrator for the certs:issue permission.";

  const SIGN_REASON = "Your role cannot sign certificate requests. Ask an administrator for the certs:issue permission.";

  const CHAIN_REASON = "Your role cannot download the CA chain. Ask an administrator for the certs:read permission.";

  const canRevoke = $derived(can("certs", "revoke"));
  const REVOKE_REASON = "Your role cannot revoke certificates. Ask an administrator for the certs:revoke permission.";
  const READ_REASON = "Your role cannot read revocation data. Ask an administrator for the certs:read permission.";

  function errText(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  let caCert = $state<GetCACertificateResponse | null>(null);
  let fingerprint = $state<string | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(can("certs", "read"));
  const hasCert = $derived(caCert !== null && caCert.certificate_pem !== "");
  let now = $state(Date.now());
  const expiry = $derived(caCert === null ? null : expiryState(caCert.not_before, caCert.not_after, now));

  // Re-render the expiry state at the next validity boundary or day-count change.
  $effect(() => {
    if (caCert === null) return;
    const delay = nextExpiryChange(caCert.not_before, caCert.not_after, now);
    if (delay === null) return;
    const timer = setTimeout(() => (now = Date.now()), Math.min(delay, MAX_TIMER_MS));
    return () => clearTimeout(timer);
  });

  type Tab = "issue" | "csr" | "revoke";
  let tab = $state<Tab>("issue");

  // ---- issue ----
  let iCN = $state("");
  let iOrg = $state("");
  let iSANs = $state("");
  let iProfile = $state("server");
  let iValidity = $state(365);
  let iBusy = $state(false);
  let iErr = $state<string | null>(null);
  let issued = $state<IssueCertificateResponse | null>(null);

  // ---- sign CSR ----
  let cCsr = $state("");
  let cProfile = $state("server");
  let cValidity = $state(365);
  let cBusy = $state(false);
  let cErr = $state<string | null>(null);
  let signed = $state<SignCSRResponse | null>(null);

  // ---- revoke / status ----
  let rSerial = $state("");
  let rConfirm = $state("");
  const revokeConfirmed = $derived(rSerial.trim() !== "" && rConfirm.trim() === rSerial.trim());
  let rReason = $state(1);
  let rBusy = $state(false);
  let rErr = $state<string | null>(null);
  let status = $state<IsRevokedResponse | null>(null);
  let statusSerial = $state("");

  let bundleBusy = $state(false);
  let crlBusy = $state(false);

  async function load(): Promise<void> {
    loading = true;
    error = null;
    fingerprint = null;
    try {
      caCert = await getSDKClient().ca.certificate();
      now = Date.now();
      if (caCert.certificate_pem !== "") {
        fingerprint = await sha256Fingerprint(decodePEM(caCert.certificate_pem)).catch(() => null);
      }
    } catch (e) {
      caCert = null;
      // No CA yet is the setup empty state, not a load failure.
      error = isMissingCA(e) ? null : e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  // The CA handler's error table (pkg/api/rest/handlers_ca.go) answers 503
  // with xkms.ErrNotConfigured when no CA is wired and ca.ErrNotInitialized
  // (wrapped by the operation) when the CA is not initialized. Any other 503,
  // including a gateway's own JSON body, stays a load failure.
  const CA_NOT_CONFIGURED = "keystore: subsystem not configured";
  const CA_NOT_INITIALIZED = "ca: not initialized";

  function isMissingCA(e: unknown): boolean {
    if (!(e instanceof XkmsApiError) || e.status !== 503) return false;
    const text = e.envelope?.error;
    if (typeof text !== "string") return false;
    return text === CA_NOT_CONFIGURED || text === CA_NOT_INITIALIZED || text.endsWith(`: ${CA_NOT_INITIALIZED}`);
  }

  async function issue(): Promise<void> {
    if (!canIssue) return;
    iBusy = true;
    iErr = null;
    issued = null;
    try {
      issued = await getSDKClient().ca.issue({
        profile: iProfile,
        common_name: iCN,
        organization: iOrg === "" ? undefined : iOrg,
        sans:
          iSANs === ""
            ? undefined
            : iSANs.split(",").map((s) => s.trim()).filter((s) => s !== ""),
        validity_days: iValidity,
      });
      showToast("success", `Certificate issued (serial ${issued.serial_number}).`);
    } catch (e) {
      iErr = `Could not issue the certificate: ${errText(e)}. Check the common name and profile, then try again.`;
    } finally {
      iBusy = false;
    }
  }

  // Signing a CSR is the path that keeps a private key where it was generated:
  // the requester proves possession, the CA never sees the key. Prefer it over
  // issue() whenever the subject can produce its own CSR.
  async function signCSR(): Promise<void> {
    if (!canIssue) return;
    if (!cCsr.includes("-----BEGIN CERTIFICATE REQUEST-----")) {
      cErr = "Paste a PEM certificate signing request (-----BEGIN CERTIFICATE REQUEST-----).";
      return;
    }
    cBusy = true;
    cErr = null;
    signed = null;
    try {
      signed = await getSDKClient().ca.signCSR({
        csr_pem: encodePEM(cCsr),
        profile: cProfile,
        validity_days: cValidity,
      });
      showToast("success", `CSR signed (serial ${signed.serial_number}).`);
    } catch (e) {
      cErr = `Could not sign the request: ${errText(e)}. Check the request and profile, then try again.`;
    } finally {
      cBusy = false;
    }
  }

  async function revoke(): Promise<void> {
    if (!canRevoke || !revokeConfirmed) return;
    const serial = rSerial.trim();
    rBusy = true;
    rErr = null;
    try {
      await getSDKClient().ca.revoke({ serial_number: serial, reason: rReason });
      showToast("success", `Serial ${serial} revoked (${reasonLabel(rReason)}).`);
      rConfirm = "";
      if (canRead) await checkStatus(serial);
    } catch (e) {
      rErr = `Could not revoke ${serial}: ${errText(e)}. Check the serial number, then try again.`;
    } finally {
      rBusy = false;
    }
  }

  async function checkStatus(serial: string): Promise<void> {
    const s = serial.trim();
    if (!canRead || s === "") return;
    rErr = null;
    status = null;
    try {
      status = await getSDKClient().ca.isRevoked(s);
      statusSerial = s;
    } catch (e) {
      rErr = e instanceof Error ? e.message : String(e);
    }
  }

  async function downloadBundle(): Promise<void> {
    if (!canRead) return;
    bundleBusy = true;
    try {
      const resp = await getSDKClient().ca.bundle();
      downloadText("xkms-ca-bundle.pem", decodePEM(resp.bundle_pem));
      showToast("success", `CA chain downloaded (${resp.certificates.length} certificates).`);
    } catch (e) {
      showToast("error", `Could not download the CA chain: ${errText(e)}. Try again in a moment.`);
    } finally {
      bundleBusy = false;
    }
  }

  async function downloadCACert(): Promise<void> {
    if (caCert === null) return;
    downloadText("xkms-ca.pem", decodePEM(caCert.certificate_pem));
  }

  async function generateCRL(): Promise<void> {
    if (!canRead) return;
    crlBusy = true;
    try {
      const resp = await getSDKClient().ca.generateCRL();
      downloadText("xkms-crl.pem", decodePEM(resp.crl_pem), "application/x-pkcs7-crl");
      showToast("success", "CRL generated and downloaded.");
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    } finally {
      crlBusy = false;
    }
  }

  // Load once read permission is known; auth/me may resolve after mount on a deep link.
  let requested = false;
  $effect(() => {
    if (canRead && !requested) {
      requested = true;
      void load();
    }
  });
</script>

<PageHeader title="Certificate authority" subtitle="Check the CA certificate, issue and sign certificates, and download the chain">
  {#snippet actions()}
    {#if !canRead}
      <span id="ca-chain-reason" class="sr-only">{CHAIN_REASON}</span>
    {/if}
    <button
      class="btn btn-sm"
      onclick={downloadBundle}
      disabled={!canRead || bundleBusy}
      title={canRead ? undefined : CHAIN_REASON}
      aria-describedby={canRead ? undefined : "ca-chain-reason"}
    >
      {bundleBusy ? "Downloading…" : "Download chain"}
    </button>
  {/snippet}
</PageHeader>

{#if !canRead}
  <Alert kind="info" class="mb-6">
    <span>Your role cannot view the CA certificate. Ask an administrator for the certs:read permission.</span>
  </Alert>
{/if}

{#if loading}
  <div role="status" class="flex items-center justify-center gap-3 py-12 text-base-content/80">
    <span class="loading loading-spinner loading-md motion-reduce:hidden" aria-hidden="true"></span>
    <span>Loading the CA certificate…</span>
  </div>
{:else}
  {#if error}
    <Alert kind="error" class="mb-6">
      <span>Could not load the CA certificate: {error}. Check that the server is reachable, then try again.</span>
      <button class="btn btn-sm" onclick={() => void load()}>Try again</button>
    </Alert>
  {:else if canRead && !hasCert}
    <div class="mb-6">
      <EmptyState
        title="No CA certificate yet"
        message="Set up the certificate authority on the server, then reload this page to issue and sign certificates."
      />
    </div>
  {/if}

  {#if caCert && hasCert}
    <section class="card bg-base-200 mb-6" aria-labelledby="ca-cert-title">
      <div class="card-body gap-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-2">
            <h2 id="ca-cert-title" class="card-title text-base">CA certificate</h2>
            {#if expiry}
              <span class="badge {expiry.badge}" data-testid="ca-expiry">{expiry.label}</span>
            {/if}
          </div>
          <button class="btn btn-ghost btn-xs" onclick={downloadCACert}>Download CA certificate</button>
        </div>
        {#if expiry}<p class="text-sm text-base-content/80">{expiry.detail}</p>{/if}
        <dl class="grid grid-cols-1 sm:grid-cols-[max-content_1fr] gap-x-6 gap-y-1 text-sm">
          <dt class="text-base-content/80">Subject</dt>
          <dd class="break-all">{caCert.subject}</dd>
          <dt class="text-base-content/80">Issuer</dt>
          <dd class="break-all">{caCert.issuer}</dd>
          <dt class="text-base-content/80">Serial</dt>
          <dd class="font-mono text-xs break-all">{caCert.serial_number}</dd>
          <dt class="text-base-content/80">Valid from</dt>
          <dd>{caCert.not_before}</dd>
          <dt class="text-base-content/80">Valid until</dt>
          <dd>{caCert.not_after}</dd>
          <dt class="text-base-content/80">SHA-256 fingerprint</dt>
          <dd class="font-mono text-xs break-all">{fingerprint ?? "Not available"}</dd>
        </dl>
      </div>
    </section>
  {/if}

  <div role="tablist" class="tabs tabs-bordered mb-4">
    <button role="tab" class="tab" class:tab-active={tab === "issue"} onclick={() => (tab = "issue")}>Issue</button>
    <button role="tab" class="tab" class:tab-active={tab === "csr"} onclick={() => (tab = "csr")}>Sign CSR</button>
    <button role="tab" class="tab" class:tab-active={tab === "revoke"} onclick={() => (tab = "revoke")}>Revoke and CRL</button>
  </div>

  {#if tab === "issue"}
    <div class="card bg-base-200">
      <div class="card-body space-y-3">
        <p class="text-sm text-base-content/80">
          The CA generates the key and returns it with the certificate. When the
          subject can produce its own key, prefer <strong>Sign CSR</strong> — the
          private key then never leaves the machine that will use it.
        </p>
        {#if iErr}<Alert kind="error"><span>{iErr}</span></Alert>{/if}
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
          <label class="form-control">
            <span class="label-text">Common name</span>
            <input class="input input-bordered input-sm" bind:value={iCN} />
          </label>
          <label class="form-control">
            <span class="label-text">Organization (optional)</span>
            <input class="input input-bordered input-sm" bind:value={iOrg} />
          </label>
          <label class="form-control md:col-span-2">
            <span class="label-text">Subject alternative names (comma-separated)</span>
            <input class="input input-bordered input-sm" placeholder="host.example.com, 10.0.0.5" bind:value={iSANs} />
          </label>
          <label class="form-control">
            <span class="label-text">Profile</span>
            <select class="select select-bordered select-sm" bind:value={iProfile}>
              <option>server</option><option>client</option>
            </select>
          </label>
          <label class="form-control">
            <span class="label-text">Validity (days)</span>
            <input type="number" class="input input-bordered input-sm" bind:value={iValidity} />
          </label>
        </div>
        {#if !canIssue}
          <p id="ca-issue-reason" class="text-sm text-base-content/80">{ISSUE_REASON}</p>
        {/if}
        <button
          class="btn btn-primary btn-sm w-fit"
          onclick={issue}
          disabled={!canIssue || iBusy || iCN === ""}
          title={canIssue ? undefined : ISSUE_REASON}
          aria-describedby={canIssue ? undefined : "ca-issue-reason"}
        >
          {iBusy ? "Issuing…" : "Issue certificate"}
        </button>
        {#if issued}
          <section aria-labelledby="ca-issued-title">
            <div class="flex flex-wrap items-center justify-between gap-2 mb-1">
              <h3 id="ca-issued-title" class="text-sm font-semibold">Issued certificate</h3>
              <span class="text-sm text-base-content/80">Serial <span class="font-mono">{issued.serial_number}</span></span>
              <button
                class="btn btn-ghost btn-xs"
                onclick={() => downloadText(`${iCN || "certificate"}.pem`, decodePEM(issued!.certificate_pem))}
              >Download</button>
            </div>
            <pre class="bg-base-300 rounded p-2 text-xs overflow-x-auto max-h-64">{decodePEM(issued.certificate_pem)}</pre>
          </section>
        {/if}
      </div>
    </div>
  {:else if tab === "csr"}
    <div class="card bg-base-200">
      <div class="card-body space-y-3">
        <p class="text-sm text-base-content/80">
          Sign a certificate signing request produced elsewhere. The requester
          proves possession of the private key; the CA never sees it.
        </p>
        {#if cErr}<Alert kind="error"><span>{cErr}</span></Alert>{/if}
        <label class="form-control">
          <span class="label-text">Certificate signing request (PEM)</span>
          <textarea
            class="textarea textarea-bordered font-mono text-xs"
            rows="8"
            placeholder="-----BEGIN CERTIFICATE REQUEST-----"
            bind:value={cCsr}
          ></textarea>
        </label>
        <div class="grid grid-cols-2 gap-3 max-w-md">
          <label class="form-control">
            <span class="label-text">Profile</span>
            <select class="select select-bordered select-sm" bind:value={cProfile}>
              <option>server</option><option>client</option>
            </select>
          </label>
          <label class="form-control">
            <span class="label-text">Validity (days)</span>
            <input type="number" class="input input-bordered input-sm" bind:value={cValidity} />
          </label>
        </div>
        {#if !canIssue}
          <p id="ca-sign-reason" class="text-sm text-base-content/80">{SIGN_REASON}</p>
        {/if}
        <button
          class="btn btn-primary btn-sm w-fit"
          onclick={signCSR}
          disabled={!canIssue || cBusy || cCsr === ""}
          title={canIssue ? undefined : SIGN_REASON}
          aria-describedby={canIssue ? undefined : "ca-sign-reason"}
        >
          {cBusy ? "Signing…" : "Sign CSR"}
        </button>
        {#if signed}
          <section class="space-y-2" aria-labelledby="ca-signed-title">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <h3 id="ca-signed-title" class="text-sm font-semibold">Signed certificate</h3>
              <span class="text-sm text-base-content/80">Serial <span class="font-mono">{signed.serial_number}</span></span>
            </div>
            <div>
              <div class="flex items-center justify-end mb-1">
                <button
                  class="btn btn-ghost btn-xs"
                  onclick={() => downloadText("signed.pem", decodePEM(signed!.certificate_pem))}
                >Download certificate</button>
              </div>
              <pre class="bg-base-300 rounded p-2 text-xs overflow-x-auto max-h-64">{decodePEM(signed.certificate_pem)}</pre>
            </div>
            {#if signed.chain_pem}
              <div>
                <div class="flex items-center justify-between mb-1">
                  <span class="text-sm text-base-content/80">Chain</span>
                  <button
                    class="btn btn-ghost btn-xs"
                    onclick={() => downloadText("chain.pem", decodePEM(signed!.chain_pem))}
                  >Download chain</button>
                </div>
                <pre class="bg-base-300 rounded p-2 text-xs overflow-x-auto max-h-40">{decodePEM(signed.chain_pem)}</pre>
              </div>
            {/if}
          </section>
        {/if}
      </div>
    </div>
  {:else}
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <div class="card bg-base-200">
        <div class="card-body space-y-3">
          <h2 class="card-title text-base">Revoke certificate</h2>
          {#if rErr}<Alert kind="error"><span>{rErr}</span></Alert>{/if}
          <label class="form-control">
            <span class="label-text">Serial number</span>
            <input class="input input-bordered input-sm font-mono" bind:value={rSerial} />
          </label>
          <label class="form-control">
            <span class="label-text">Reason (RFC 5280)</span>
            <select class="select select-bordered select-sm" bind:value={rReason}>
              {#each REVOCATION_REASONS as r (r.value)}
                <option value={r.value}>{r.value} — {r.label}</option>
              {/each}
            </select>
            <span class="label-text-alt">
              Recorded in the CRL. "keyCompromise" tells relying parties to
              distrust everything that key signed, not just this certificate.
            </span>
          </label>
          <label class="form-control">
            <span class="label-text">Type the serial number to confirm</span>
            <input class="input input-bordered input-sm font-mono" autocomplete="off" bind:value={rConfirm} />
            {#if rSerial.trim() !== ""}
              <span class="label-text-alt text-base-content/80">
                Revoking {rSerial.trim()} cannot be undone. Type {rSerial.trim()} to confirm.
              </span>
            {/if}
          </label>
          {#if !canRevoke}
            <p id="ca-revoke-reason" class="text-sm text-base-content/80">{REVOKE_REASON}</p>
          {/if}
          {#if !canRead}
            <span id="ca-read-reason" class="sr-only">{READ_REASON}</span>
          {/if}
          <div class="flex flex-wrap gap-2">
            <button
              class="btn btn-error btn-outline btn-sm"
              onclick={revoke}
              disabled={!canRevoke || rBusy || !revokeConfirmed}
              title={canRevoke ? undefined : REVOKE_REASON}
              aria-describedby={canRevoke ? undefined : "ca-revoke-reason"}
            >
              {rBusy ? "Revoking…" : "Revoke"}
            </button>
            <button
              class="btn btn-sm"
              onclick={() => void checkStatus(rSerial)}
              disabled={!canRead || rSerial === ""}
              title={canRead ? undefined : READ_REASON}
              aria-describedby={canRead ? undefined : "ca-read-reason"}
            >
              Check status
            </button>
          </div>
          {#if status}
            <Alert kind={status.revoked ? "error" : "success"}>
              <span>
                <span class="font-mono text-xs">{statusSerial}</span>
                {#if status.revoked}
                  is <strong>revoked</strong> ({reasonLabel(status.reason)}).
                {:else}
                  is <strong>not revoked</strong>.
                {/if}
              </span>
            </Alert>
          {/if}
        </div>
      </div>

      <div class="card bg-base-200">
        <div class="card-body space-y-3">
          <h2 class="card-title text-base">Revocation list</h2>
          <p class="text-sm text-base-content/80">
            Generates a fresh CRL signed by the CA and downloads it. Publish it
            wherever your relying parties fetch their CRL distribution point.
          </p>
          <button
            class="btn btn-sm w-fit"
            onclick={generateCRL}
            disabled={!canRead || crlBusy}
            title={canRead ? undefined : READ_REASON}
            aria-describedby={canRead ? undefined : "ca-read-reason"}
          >
            {crlBusy ? "Generating…" : "Generate CRL"}
          </button>
          <div class="divider my-1"></div>
          <p class="text-sm text-base-content/80">
            TCG EK/AK issuance and TPM device enrollment run against hardware on
            the device being provisioned, so they stay in
            <code class="font-mono">xkmsctl ca tcg</code>.
          </p>
        </div>
      </div>
    </div>
  {/if}
{/if}
