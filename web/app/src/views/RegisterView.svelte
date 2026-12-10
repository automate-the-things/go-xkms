<script lang="ts">
  // The server decides who may create an account; this screen only reflects what it reports.
  import { tick } from "svelte";
  import { setAuthenticated } from "@go-xkms/svelte-auth";
  import type { WebAuthnBeginRegistrationRequest } from "@go-xkms/sdk";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { getAuthContext } from "$lib/auth.ts";
  import {
    SIGNIN_COPY,
    classifyCeremonyError,
    errorStatus,
    isUnreachable,
    loadSignInOptions,
    type SignInOptions,
  } from "$lib/signin.ts";
  import { loadSession } from "$stores/session.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";

  const client = getSDKClient();
  const provider = getAuthContext().provider;

  const CLOSED =
    "This server doesn't accept new passkeys. Ask your administrator to create your account, then sign in.";
  const NO_PASSKEY =
    "This browser can't create a passkey. Open the console in a browser or on a device that supports passkeys.";
  const REFUSED =
    "This server doesn't accept a new account for this email address. If you already have a passkey, sign in; otherwise ask your administrator to create your account.";
  const CANCELLED =
    "The passkey prompt was closed before your passkey was created. Select Create an account to try again.";
  const INVALID =
    "The server couldn't accept these details. Check the email address and display name, then try again.";
  const EMPTY_EMAIL = "Enter your email address to create an account.";
  const NO_TOKEN = "Your passkey was created but no session came back. Sign in with your new passkey.";
  const FAILED = "Account creation failed. Try again, and if it happens again ask your administrator.";
  const PROMPT = "Create your passkey when your browser asks for it.";

  let options = $state<SignInOptions | null>(null);
  let email = $state("");
  let displayName = $state("");
  let busy = $state(false);
  let prompting = $state(false);
  let errorMessage = $state("");
  let emailInput = $state<HTMLInputElement | null>(null);
  let alertBox = $state<HTMLDivElement | null>(null);

  $effect(() => {
    let cancelled = false;
    void loadSignInOptions(provider, client).then(async (loaded) => {
      if (cancelled) return;
      options = loaded;
      await tick();
      emailInput?.focus();
    });
    return () => {
      cancelled = true;
    };
  });

  const canRegister = $derived(
    options !== null && options.serverAcceptsPasskeys && options.methods.includes("passkey"),
  );

  async function showError(message: string): Promise<void> {
    errorMessage = message;
    await tick();
    alertBox?.focus();
  }

  function beginError(e: unknown): string {
    const status = errorStatus(e);
    if (status === 403) return REFUSED;
    if (status === 400 || status === 409) return INVALID;
    if (isUnreachable(e)) return SIGNIN_COPY.unreachable;
    return FAILED;
  }

  async function createAccount(event?: SubmitEvent): Promise<void> {
    event?.preventDefault();
    if (busy) return;
    errorMessage = "";
    const address = email.trim();
    if (!address) {
      await showError(EMPTY_EMAIL);
      return;
    }
    busy = true;
    try {
      let begin;
      try {
        const req: WebAuthnBeginRegistrationRequest = { email: address };
        const name = displayName.trim();
        if (name) req.display_name = name;
        begin = await client.auth.webAuthnRegisterBegin(req);
      } catch (e: unknown) {
        await showError(beginError(e));
        return;
      }

      let credential;
      prompting = true;
      try {
        credential = await provider.createCredential(begin.options);
      } catch (e: unknown) {
        const problem = classifyCeremonyError(e);
        await showError(problem === "cancelled" ? CANCELLED : problem === "no-passkey" ? NO_PASSKEY : FAILED);
        return;
      } finally {
        prompting = false;
      }

      let resp;
      try {
        resp = await client.auth.webAuthnRegisterFinish(begin.sessionId, credential);
      } catch (e: unknown) {
        await showError(isUnreachable(e) ? SIGNIN_COPY.unreachable : FAILED);
        return;
      }
      if (!resp.token) {
        await showError(NO_TOKEN);
        return;
      }
      setAuthenticated({ access_token: resp.token, refresh_token: resp.refresh_token });
      await loadSession();
      navigateTo("/dashboard");
    } finally {
      busy = false;
    }
  }
</script>

<div class="min-h-screen flex items-center justify-center bg-base-200 p-4">
  <section
    class="card bg-base-100 w-full max-w-md shadow-sm border border-base-300"
    aria-labelledby="register-title"
  >
    <div class="card-body gap-5">
      <header class="space-y-1">
        <h1 id="register-title" class="text-2xl font-semibold text-base-content">Create an account</h1>
        <p class="text-sm text-base-content/80">
          Your account signs in with a passkey kept on this device or a security key.
        </p>
      </header>

      {#if errorMessage}
        <div
          bind:this={alertBox}
          id="register-error"
          class="alert alert-error text-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-base-content"
          role="alert"
          tabindex="-1"
        >
          <span>{errorMessage}</span>
        </div>
      {/if}

      {#if options === null}
        <div class="flex items-center gap-3 py-4" role="status" aria-live="polite">
          <span class="loading loading-spinner loading-sm motion-reduce:hidden" aria-hidden="true"></span>
          <span class="text-sm text-base-content/80">Checking sign-in options…</span>
        </div>
      {:else if !options.serverAcceptsPasskeys}
        <p class="text-sm text-base-content">{CLOSED}</p>
      {:else if !canRegister}
        <p class="text-sm text-base-content">{NO_PASSKEY}</p>
      {:else}
        <ol class="text-sm text-base-content/80 list-decimal list-inside space-y-1">
          <li>Enter your email address.</li>
          <li>Create your passkey when your browser asks.</li>
          <li>You are signed in to the console.</li>
        </ol>
        <form class="flex flex-col gap-3" onsubmit={(e) => void createAccount(e)} novalidate>
          <div class="flex flex-col gap-1">
            <label for="register-email" class="text-sm font-medium text-base-content">Email address</label>
            <input
              bind:this={emailInput}
              bind:value={email}
              id="register-email"
              type="email"
              class="input input-bordered w-full"
              autocomplete="username"
              autocapitalize="none"
              spellcheck="false"
              aria-describedby={errorMessage ? "register-error" : undefined}
              aria-invalid={errorMessage === EMPTY_EMAIL ? "true" : undefined}
            />
          </div>
          <div class="flex flex-col gap-1">
            <label for="register-display-name" class="text-sm font-medium text-base-content">Display name</label>
            <input
              bind:value={displayName}
              id="register-display-name"
              type="text"
              class="input input-bordered w-full"
              autocomplete="name"
              aria-describedby="register-display-name-help"
            />
            <p id="register-display-name-help" class="text-xs text-base-content/80">
              Optional. Shown to administrators instead of your email address.
            </p>
          </div>
          <button type="submit" class="btn btn-primary w-full" disabled={busy}>
            {#if busy}
              <span class="loading loading-spinner loading-sm motion-reduce:hidden" aria-hidden="true"></span>
            {/if}
            Create an account
          </button>
          {#if prompting}
            <p class="text-sm text-base-content/80" role="status" aria-live="polite">{PROMPT}</p>
          {/if}
        </form>
      {/if}

      {#if options !== null}
        <p class="text-sm text-base-content/80 text-center">
          Already have a passkey?
          <button
            type="button"
            class="link link-primary font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            onclick={() => navigateTo("/login")}
          >Sign in</button>
        </p>
      {/if}
    </div>
  </section>
</div>
