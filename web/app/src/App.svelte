<script lang="ts">
  import { authStore } from "@go-xkms/svelte-auth";
  import { routerStore, navigateTo } from "$stores/router.svelte.ts";
  import { sessionStore, loadSession } from "$stores/session.svelte.ts";
  import AppShell from "$components/AppShell.svelte";
  import ToastContainer from "$components/ToastContainer.svelte";
  import PlaceholderView from "$components/PlaceholderView.svelte";
  import LoginView from "$views/LoginView.svelte";
  import RegisterView from "$views/RegisterView.svelte";
  import DashboardView from "$views/DashboardView.svelte";
  import BackendsView from "$views/BackendsView.svelte";
  import SettingsView from "$views/SettingsView.svelte";
  import KeysView from "$views/KeysView.svelte";
  import CertificatesView from "$views/CertificatesView.svelte";
  import CertDetailView from "$views/CertDetailView.svelte";
  import PinView from "$views/PinView.svelte";
  import TpmPoliciesView from "$views/TpmPoliciesView.svelte";
  import UsersView from "$views/UsersView.svelte";
  import TenantsView from "$views/TenantsView.svelte";
  import PasswordsView from "$views/PasswordsView.svelte";
  import OidcCredentialsView from "$views/OidcCredentialsView.svelte";
  import SigningKeysView from "$views/SigningKeysView.svelte";
  import KeyImportView from "$views/KeyImportView.svelte";
  import KeyToolsView from "$views/KeyToolsView.svelte";
  import KeySafetyView from "$views/KeySafetyView.svelte";
  import SignServerView from "$views/SignServerView.svelte";
  import PlatformView from "$views/PlatformView.svelte";
  import PivView from "$views/PivView.svelte";
  import CaView from "$views/CaView.svelte";
  import SshView from "$views/SshView.svelte";
  import FrostView from "$views/FrostView.svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import Alert from "$components/Alert.svelte";
  import { can } from "$stores/session.svelte.ts";
  import { routeRequirement } from "$lib/nav.ts";

  // Once authenticated, ensure the session (permissions + capabilities) is
  // loaded before the shell gates navigation. Runs whenever auth status flips.
  $effect(() => {
    // A failed load waits for Retry rather than looping against the server.
    if (
      authStore.status === "authenticated" &&
      sessionStore.me === null &&
      !sessionStore.loading &&
      !sessionStore.error
    ) {
      void loadSession();
    }
  });

  const authenticated = $derived(authStore.status === "authenticated");
  // The effect above stops after a failed load, so the shell says so on
  // every route; otherwise the dashboard would wait for permissions forever.
  const sessionFailed = $derived(sessionStore.me === null && !!sessionStore.error && !sessionStore.loading);

  // Routes reached by typing the address are gated here as well as in the
  // sidebar, so a role without the permission sees why instead of a view
  // whose every call the server refuses.
  const gatedRoutes = new Set(["keyImport", "keyTools", "keySafety", "signServer"]);
  const requirement = $derived(
    gatedRoutes.has(routerStore.name) ? routeRequirement(routerStore.name) : undefined,
  );
  const routeDenied = $derived(
    requirement !== undefined && !can(requirement.resource, requirement.action),
  );
</script>

{#if !authenticated}
  <!-- Signed out: only the two credential-acquisition screens exist. -->
  {#if routerStore.name === "register"}
    <RegisterView />
  {:else}
    <LoginView />
  {/if}
{:else}
  <AppShell>
    {#if sessionFailed}
      <!-- The session failed to load: say so and offer a retry on every route; a gated view stays unmounted. -->
      <Alert kind="error">
        <span>Your session could not be loaded: {sessionStore.error}</span>
        <button type="button" class="btn btn-sm" onclick={() => void loadSession()}>Retry</button>
      </Alert>
    {/if}
    {#if requirement && sessionStore.me === null}
      <!-- The session is still loading, or failed; the gate cannot judge. -->
    {:else if requirement && routeDenied}
      <PageHeader title="No access" />
      <Alert kind="info">
        <span>Your role does not hold the {requirement.resource} {requirement.action} permission this page needs.</span>
      </Alert>
    {:else if routerStore.name === "dashboard"}
      <DashboardView />
    {:else if routerStore.name === "backends"}
      <BackendsView />
    {:else if routerStore.name === "keys"}
      <KeysView />
    {:else if routerStore.name === "certificates"}
      {#if routerStore.params.id}
        <CertDetailView id={routerStore.params.id} tab={routerStore.params.tab ?? "overview"} backendId={routerStore.params.backend ?? ""} />
      {:else}
        <CertificatesView />
      {/if}
    {:else if routerStore.name === "ca"}
      <CaView />
    {:else if routerStore.name === "pin"}
      <PinView />
    {:else if routerStore.name === "piv"}
      <PivView />
    {:else if routerStore.name === "ssh"}
      <SshView />
    {:else if routerStore.name === "tpmPolicies"}
      <TpmPoliciesView />
    {:else if routerStore.name === "signingKeys"}
      <SigningKeysView />
    {:else if routerStore.name === "keyImport"}
      <KeyImportView />
    {:else if routerStore.name === "keyTools"}
      <KeyToolsView />
    {:else if routerStore.name === "keySafety"}
      <KeySafetyView />
    {:else if routerStore.name === "signServer"}
      <SignServerView />
    {:else if routerStore.name === "users"}
      <UsersView />
    {:else if routerStore.name === "frost"}
      <FrostView />
    {:else if routerStore.name === "tenants"}
      <TenantsView />
    {:else if routerStore.name === "passwords"}
      <PasswordsView />
    {:else if routerStore.name === "oidcCredentials"}
      <OidcCredentialsView />
    {:else if routerStore.name === "platform"}
      <PlatformView />
    {:else if routerStore.name === "settings"}
      <SettingsView />
    {:else if routerStore.name === "login" || routerStore.name === "register"}
      <!-- Already authenticated; send credential screens to the dashboard. -->
      {(navigateTo("/dashboard"), "")}
    {:else}
      <PlaceholderView title="Not found" />
    {/if}
  </AppShell>
{/if}

<ToastContainer />
