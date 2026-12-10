<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import StatCard from "$components/StatCard.svelte";
  import EmptyState from "$components/EmptyState.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import Alert from "$components/Alert.svelte";
  import type { LockoutStatusResponse } from "@go-xkms/sdk";

  let lockout = $state<LockoutStatusResponse | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let busy = $state(false);

  let soCurrent = $state("");
  let soNew = $state("");
  let userCurrent = $state("");
  let userNew = $state("");
  let resetSO = $state("");

  const writeReason = "Your role does not allow changing PINs (pin:write).";
  const canWrite = $derived(can("pin", "write"));

  function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      lockout = await getSDKClient().pin.lockoutStatus();
    } catch (e) {
      error = message(e);
    } finally {
      loading = false;
    }
  }

  async function run(action: () => Promise<unknown>, done: string, what: string, fix: string): Promise<boolean> {
    if (!canWrite) return false;
    busy = true;
    try {
      await action();
      showToast("success", done);
      return true;
    } catch (e) {
      showToast("error", `Could not ${what}: ${message(e)}. ${fix}`);
      return false;
    } finally {
      busy = false;
    }
  }

  async function changeSO(): Promise<void> {
    const ok = await run(
      () => getSDKClient().pin.changeSO({ current_so_pin: soCurrent, new_so_pin: soNew }),
      "SO PIN changed.",
      "change the SO PIN",
      "Check the current SO PIN and try again.",
    );
    if (ok) {
      soCurrent = "";
      soNew = "";
    }
  }

  async function changeUser(): Promise<void> {
    const ok = await run(
      () => getSDKClient().pin.changeUser({ current_user_pin: userCurrent, new_user_pin: userNew }),
      "User PIN changed.",
      "change the user PIN",
      "Check the current PIN and try again.",
    );
    if (ok) {
      userCurrent = "";
      userNew = "";
    }
  }

  async function resetLockout(): Promise<void> {
    const ok = await run(
      () => getSDKClient().pin.resetLockout({ so_pin: resetSO }),
      "Lockout counter reset.",
      "reset the lockout",
      "Check the SO PIN and try again.",
    );
    if (ok) {
      resetSO = "";
      await load();
    }
  }

  // Mount-time load: the view has no reactive inputs.
  onMount(() => {
    void load();
  });

  const focus = "focus-visible:outline-2 focus-visible:outline-offset-2";
</script>

<PageHeader title="PIN" subtitle="Security officer and user PINs of the token" />

{#if loading}
  <div class="flex items-center justify-center gap-3 py-12" role="status" aria-label="Loading PIN status">
    <span class="loading loading-spinner loading-lg motion-reduce:hidden" aria-hidden="true"></span>
    <span class="text-base-content/80">Loading PIN status…</span>
  </div>
{:else if error}
  <Alert kind="error" class="mb-6">
    <span>Could not load PIN status: {error}. Check that the token is connected, then try again.</span>
    <button class="btn btn-sm {focus}" onclick={() => void load()}>Try again</button>
  </Alert>
{:else if lockout}
  <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-6">
    <StatCard label="Failed attempts" value={lockout.failed_attempts} />
    <StatCard label="Max attempts" value={lockout.max_attempts} />
    <StatCard label="Locked" value={lockout.is_locked ? "yes" : "no"} />
  </div>
{:else}
  <EmptyState
    title="No PIN status reported."
    message="Set an SO PIN on the token, then reload this page to see its lockout counters."
  />
{/if}

<span id="pin-write-reason" class="sr-only">{writeReason}</span>

<div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
  <section class="card bg-base-200" aria-labelledby="pin-so-title">
    <div class="card-body gap-3">
      <h2 id="pin-so-title" class="card-title text-base">SO PIN</h2>
      <input type="password" class="input input-bordered {focus}" aria-label="Current SO PIN" placeholder="Current SO PIN" bind:value={soCurrent} />
      <input type="password" class="input input-bordered {focus}" aria-label="New SO PIN" placeholder="New SO PIN" bind:value={soNew} />
      <button
        class="btn btn-primary btn-sm w-fit {focus}"
        onclick={changeSO}
        disabled={!canWrite || busy || soNew === ""}
        title={canWrite ? undefined : writeReason}
        aria-describedby={canWrite ? undefined : "pin-write-reason"}>Change SO PIN</button
      >
    </div>
  </section>

  <section class="card bg-base-200" aria-labelledby="pin-user-title">
    <div class="card-body gap-3">
      <h2 id="pin-user-title" class="card-title text-base">User PIN</h2>
      <input type="password" class="input input-bordered {focus}" aria-label="Current user PIN" placeholder="Current user PIN" bind:value={userCurrent} />
      <input type="password" class="input input-bordered {focus}" aria-label="New user PIN" placeholder="New user PIN" bind:value={userNew} />
      <button
        class="btn btn-primary btn-sm w-fit {focus}"
        onclick={changeUser}
        disabled={!canWrite || busy || userNew === ""}
        title={canWrite ? undefined : writeReason}
        aria-describedby={canWrite ? undefined : "pin-write-reason"}>Change user PIN</button
      >
    </div>
  </section>

  <section class="card bg-base-200" aria-labelledby="pin-lockout-title">
    <div class="card-body gap-3">
      <h2 id="pin-lockout-title" class="card-title text-base">Lockout</h2>
      <p class="text-sm text-base-content/80">Clears the failed-attempt counter. Needs the SO PIN.</p>
      <input type="password" class="input input-bordered {focus}" aria-label="SO PIN" placeholder="SO PIN" bind:value={resetSO} />
      <button
        class="btn btn-warning btn-sm w-fit {focus}"
        onclick={resetLockout}
        disabled={!canWrite || busy || resetSO === ""}
        title={canWrite ? undefined : writeReason}
        aria-describedby={canWrite ? undefined : "pin-write-reason"}>Reset lockout</button
      >
    </div>
  </section>
</div>
