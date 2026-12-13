<script lang="ts">
  import PageHeader from "$components/PageHeader.svelte";
  import Alert from "$components/Alert.svelte";
  import DetailTabs from "$components/DetailTabs.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can, hasCapability } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import { action, detailPath, pickTab, userTabs, type UserTabId } from "$lib/access.ts";
  import type { UserCredentialItem, UserInfo } from "@go-xkms/sdk";

  interface Props {
    id: string;
    tab?: string;
  }

  let { id, tab }: Props = $props();

  const tabs = $derived(userTabs(can, hasCapability));
  const active = $derived(pickTab(tabs, tab));

  let user = $state<UserInfo | null>(null);
  let loadError = $state<string | null>(null);
  let passkeys = $state<UserCredentialItem[] | null>(null);
  let passkeysError = $state<string | null>(null);
  let busy = $state(false);
  let bindThumb = $state("");
  let bindNotAfter = $state("");

  const enableAct = $derived(action(can, "users", "enable"));
  const disableAct = $derived(action(can, "users", "disable"));
  const bindAct = $derived(action(can, "users", "update"));

  function select(next: UserTabId): void {
    navigateTo(detailPath({ kind: "user", id, tab: next }));
  }

  async function loadUser(target: string): Promise<void> {
    loadError = null;
    try {
      const got = await getSDKClient().users.get(target);
      if (target === id) {
        user = got;
      }
    } catch (e) {
      if (target === id) {
        loadError = (e as Error).message;
      }
    }
  }

  // Every request captures the user it targets: App.svelte reuses this
  // view across user IDs, so a result or error that lands after the route
  // moved to another user is dropped, never shown against the new user.
  async function loadPasskeys(target: string): Promise<void> {
    passkeysError = null;
    try {
      const got = (await getSDKClient().users.credentials(target)).credentials ?? [];
      if (target === id) {
        passkeys = got;
      }
    } catch (e) {
      if (target === id) {
        passkeysError = (e as Error).message;
      }
    }
  }

  // Derived values compare by value: a route change that only switches the
  // tab (a new props object, the same id) does not re-run the load below.
  const userId = $derived(id);
  const canView = $derived(active !== undefined);

  // Reload only when the user changes; load only what the role may read:
  // a role without users:read never calls.
  $effect(() => {
    const target = userId;
    user = null;
    loadError = null;
    passkeys = null;
    passkeysError = null;
    // A certificate-binding draft belongs to the user it was typed for.
    bindThumb = "";
    bindNotAfter = "";
    busy = false;
    if (target !== "" && canView) {
      void loadUser(target);
    }
  });

  $effect(() => {
    if (active === "passkeys" && passkeys === null && passkeysError === null) {
      void loadPasskeys(userId);
    }
  });

  async function setEnabled(on: boolean): Promise<void> {
    const act = on ? enableAct : disableAct;
    if (!act.allowed || user === null) {
      return;
    }
    const target = id;
    busy = true;
    try {
      const c = getSDKClient().users;
      const got = on ? await c.enable(target) : await c.disable(target);
      if (target !== id) {
        return;
      }
      user = got;
      showToast("success", `User ${on ? "enabled" : "disabled"}`);
    } catch (e) {
      if (target === id) {
        showToast("error", (e as Error).message);
      }
    } finally {
      if (target === id) {
        busy = false;
      }
    }
  }

  async function bind(): Promise<void> {
    if (!bindAct.allowed) {
      return;
    }
    const notAfter = Math.floor(new Date(bindNotAfter).getTime() / 1000);
    if (bindThumb.trim() === "" || !Number.isFinite(notAfter)) {
      showToast("error", "Enter a thumbprint and an expiry date");
      return;
    }
    const target = id;
    busy = true;
    try {
      await getSDKClient().users.bindCert(target, { thumbprint: bindThumb.trim(), not_after_unix: notAfter });
      if (target !== id) {
        return;
      }
      showToast("success", "Certificate bound");
      bindThumb = "";
      bindNotAfter = "";
    } catch (e) {
      if (target === id) {
        showToast("error", (e as Error).message);
      }
    } finally {
      if (target === id) {
        busy = false;
      }
    }
  }
</script>

<PageHeader title={user?.display_name || id} subtitle="User" />

<p class="mb-2"><a class="link text-sm" href="#/users">← Users</a></p>

<DetailTabs {tabs} {active} onselect={select} />

{#if active === undefined}
  <Alert kind="warning">Your role cannot view users.</Alert>
{:else if loadError !== null}
  <Alert kind="error">{loadError}</Alert>
{:else if user === null}
  <p class="text-sm opacity-70">Loading…</p>
{:else if active === "profile"}
  <section data-testid="user-profile" class="space-y-2">
    <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
      <dt class="font-semibold">Username</dt><dd>{user.username}</dd>
      <dt class="font-semibold">Display name</dt><dd>{user.display_name ?? "—"}</dd>
      <dt class="font-semibold">Status</dt><dd>{user.enabled ? "Enabled" : "Disabled"}</dd>
      <dt class="font-semibold">Created</dt><dd>{user.created_at}</dd>
      <dt class="font-semibold">Last login</dt><dd>{user.last_login ?? "—"}</dd>
    </dl>
    {#if user.enabled}
      <button
        class="btn btn-sm"
        disabled={busy || !disableAct.allowed}
        title={disableAct.reason}
        onclick={() => setEnabled(false)}>Disable</button
      >
    {:else}
      <button
        class="btn btn-sm"
        disabled={busy || !enableAct.allowed}
        title={enableAct.reason}
        onclick={() => setEnabled(true)}>Enable</button
      >
    {/if}
  </section>
{:else if active === "roles"}
  <section data-testid="user-roles">
    {#if user.roles?.length}
      <ul class="list-disc pl-6 text-sm">
        {#each user.roles as r (r)}<li>{r}</li>{/each}
      </ul>
    {:else}
      <p class="text-sm opacity-70">This user holds no roles.</p>
    {/if}
  </section>
{:else if active === "passkeys"}
  <section data-testid="user-passkeys">
    {#if passkeysError !== null}
      <Alert kind="error">{passkeysError}</Alert>
    {:else if passkeys === null}
      <p class="text-sm opacity-70">Loading…</p>
    {:else if passkeys.length === 0}
      <p class="text-sm opacity-70">No passkeys registered.</p>
    {:else}
      <ul class="list-disc pl-6 text-sm">
        {#each passkeys as p (p.id)}<li>{p.name || p.id}</li>{/each}
      </ul>
    {/if}
  </section>
{:else if active === "bindings"}
  <section data-testid="user-bindings" class="space-y-2 max-w-md">
    <p class="text-sm" data-testid="bind-thumb-help">
      Bind a client certificate to this user by its SPKI thumbprint: the SHA-256 digest of the certificate's
      SubjectPublicKeyInfo (DER), encoded as unpadded base64url. This is not the certificate fingerprint, which
      hashes the whole certificate and will not match at login. To compute it:
    </p>
    <pre class="text-xs whitespace-pre-wrap break-all"><code
        >openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '='</code
      ></pre>
    {#if !bindAct.allowed}
      <Alert kind="info">{bindAct.reason}</Alert>
    {/if}
    <label class="form-control">
      <span class="label-text">Thumbprint</span>
      <input class="input input-bordered input-sm" bind:value={bindThumb} disabled={!bindAct.allowed} />
    </label>
    <label class="form-control">
      <span class="label-text">Not after</span>
      <input type="date" class="input input-bordered input-sm" bind:value={bindNotAfter} disabled={!bindAct.allowed} />
    </label>
    <button class="btn btn-primary btn-sm" disabled={busy || !bindAct.allowed} title={bindAct.reason} onclick={bind}
      >Bind</button
    >
  </section>
{/if}
