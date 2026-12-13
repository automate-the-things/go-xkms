<script lang="ts">
  import { authStore } from "@go-xkms/svelte-auth";
  import { routerStore, navigateTo } from "$stores/router.svelte.ts";
  import { sessionStore, loadSession } from "$stores/session.svelte.ts";
  import AppShell from "$components/AppShell.svelte";
  import ToastContainer from "$components/ToastContainer.svelte";
  import PlaceholderView from "$components/PlaceholderView.svelte";
  import TenantEntitlementsView from "$views/TenantEntitlementsView.svelte";
  import LoginView from "$views/LoginView.svelte";
  import UserCertBindingView from "$views/UserCertBindingView.svelte";
  import RegisterView from "$views/RegisterView.svelte";
  import InviteView from "$views/InviteView.svelte";
  import PlatformSecretNamesView from "$views/PlatformSecretNamesView.svelte";
  import DashboardView from "$views/DashboardView.svelte";
  import TrustBundleView from "$views/TrustBundleView.svelte";
  import BackendsView from "$views/BackendsView.svelte";
  import SshKeyImportView from "$views/SshKeyImportView.svelte";
  import SettingsView from "$views/SettingsView.svelte";
  import FrostKeyImportView from "$views/FrostKeyImportView.svelte";
  import KeysView from "$views/KeysView.svelte";
  import TenantQuotasView from "$views/TenantQuotasView.svelte";
  import KeySafetyView from "$views/KeySafetyView.svelte";
  import OtaImageKeysView from "$views/OtaImageKeysView.svelte";
  import CryptoToolsView from "$views/CryptoToolsView.svelte";
  import TrustRootsView from "$views/TrustRootsView.svelte";
  import KeyAccessPolicyView from "$views/KeyAccessPolicyView.svelte";
  import KeyRotationPolicyView from "$views/KeyRotationPolicyView.svelte";
  import KeyMetadataView from "$views/KeyMetadataView.svelte";
  import BackendDiagnosticsView from "$views/BackendDiagnosticsView.svelte";
  import KeyHmacView from "$views/KeyHmacView.svelte";
  import BootstrapKeysView from "$views/BootstrapKeysView.svelte";
  import KeyRewrapView from "$views/KeyRewrapView.svelte";
  import WrappedDataKeyView from "$views/WrappedDataKeyView.svelte";
  import KeyBatchView from "$views/KeyBatchView.svelte";
  import SshSignView from "$views/SshSignView.svelte";
  import KeyPublicKeyView from "$views/KeyPublicKeyView.svelte";
  import KeyLifecycleView from "$views/KeyLifecycleView.svelte";
  import TpmPolicyDetailView from "$views/TpmPolicyDetailView.svelte";
  import CertificatesView from "$views/CertificatesView.svelte";
  import CertImportView from "$views/CertImportView.svelte";
  import CertDetailView from "$views/CertDetailView.svelte";
  import PinView from "$views/PinView.svelte";
  import PinSetupView from "$views/PinSetupView.svelte";
  import TpmPoliciesView from "$views/TpmPoliciesView.svelte";
  import SealView from "$views/SealView.svelte";
  import TpmKeyPolicyView from "$views/TpmKeyPolicyView.svelte";
  import UserDetailView from "$views/UserDetailView.svelte";\n  import TenantDetailView from "$views/TenantDetailView.svelte";\n  import UsersView from "$views/UsersView.svelte";
  import AddPasskeyView from "$views/AddPasskeyView.svelte";
  import TenantsView from "$views/TenantsView.svelte";
  import RouteGate from "$components/RouteGate.svelte";
  import TenantTpmView from "$views/TenantTpmView.svelte";
  import PasswordsView from "$views/PasswordsView.svelte";
  import PasswordAccessModeView from "$views/PasswordAccessModeView.svelte";
  import OidcCredentialsView from "$views/OidcCredentialsView.svelte";
  import SigningKeysView from "$views/SigningKeysView.svelte";
  import PlatformView from "$views/PlatformView.svelte";
  import BootCredentialsView from "$views/BootCredentialsView.svelte";
  import PivView from "$views/PivView.svelte";
  import PivSlotsView from "$views/PivSlotsView.svelte";
  import CaView from "$views/CaView.svelte";
  import TcgCertsView from "$views/TcgCertsView.svelte";
  import SshView from "$views/SshView.svelte";
  import SshTrustView from "$views/SshTrustView.svelte";
  import FrostView from "$views/FrostView.svelte";
  import KeyVersionsView from "$views/KeyVersionsView.svelte";
  import SystemHealthView from "$views/SystemHealthView.svelte";

  // Once authenticated, ensure the session (permissions + capabilities) is
  // loaded before the shell gates navigation. Runs whenever auth status flips.
  $effect(() => {
    if (authStore.status === "authenticated" && sessionStore.me === null && !sessionStore.loading) {
      void loadSession();
    }
  });

  const authenticated = $derived(authStore.status === "authenticated");
</script>

{#if !authenticated}
  <!-- Signed out: only the two credential-acquisition screens exist. -->
  {#if routerStore.name === "register"}
    <RegisterView />
  {:else if routerStore.name === "invite"}
    <InviteView tenant={routerStore.params.tenant ?? ""} token={routerStore.params.token ?? ""} />
  {:else}
    <LoginView />
  {/if}
{:else}
  <AppShell>
    <!-- Ruling 972 (1): a view whose subsystem the server reports off shows
         the setting to turn on instead of mounting (stores/capabilities). -->
    <RouteGate route={routerStore.name}>
    {#if routerStore.name === "dashboard"}
      <DashboardView />
    {:else if routerStore.name === "trustBundle"}<TrustBundleView />
    {:else if routerStore.name === "backends"}
      <BackendsView />
    {:else if routerStore.name === "sshKeyImport"}<SshKeyImportView />
    {:else if routerStore.name === "keys"}
      <KeysView />
    {:else if routerStore.name === "keyVersions"}<KeyVersionsView />
    {:else if routerStore.name === "certificates"}
      {#if routerStore.params.id}
        <CertDetailView id={routerStore.params.id} tab={routerStore.params.tab ?? "overview"} backendId={routerStore.params.backend ?? ""} />
      {:else}
        <CertificatesView />
      {/if}
    {:else if routerStore.name === "certImport"}<CertImportView />
    {:else if routerStore.name === "ca"}
      <CaView />
    {:else if routerStore.name === "caTcg"}<TcgCertsView />
    {:else if routerStore.name === "pin"}
      <PinView />
    {:else if routerStore.name === "pinSetup"}<PinSetupView />
    {:else if routerStore.name === "piv"}
      <PivView />
    {:else if routerStore.name === "pivSlots"}<PivSlotsView />
    {:else if routerStore.name === "userCertBinding"}<UserCertBindingView />
    {:else if routerStore.name === "ssh"}
      <SshView />
    {:else if routerStore.name === "sshTrust"}<SshTrustView />
    {:else if routerStore.name === "tpmPolicies"}
      <TpmPoliciesView />
    {:else if routerStore.name === "seal"}<SealView />
    {:else if routerStore.name === "tpmKeyPolicy"}<TpmKeyPolicyView />
    {:else if routerStore.name === "signingKeys"}
      <SigningKeysView />
    {:else if routerStore.name === "users"}
      <UsersView />
    {:else if routerStore.name === "addPasskey"}<AddPasskeyView />
    {:else if routerStore.name === "frost"}
      <FrostView />
    {:else if routerStore.name === "tenantQuotas"}<TenantQuotasView />
    {:else if routerStore.name === "frostKeyImport"}<FrostKeyImportView />
    {:else if routerStore.name === "keySafety"}<KeySafetyView />
    {:else if routerStore.name === "otaImageKeys"}<OtaImageKeysView />
    {:else if routerStore.name === "cryptoTools"}<CryptoToolsView />
    {:else if routerStore.name === "trustRoots"}<TrustRootsView />
    {:else if routerStore.name === "keyAccessPolicy"}<KeyAccessPolicyView />
    {:else if routerStore.name === "keyRotationPolicy"}<KeyRotationPolicyView />
    {:else if routerStore.name === "keyMetadata"}<KeyMetadataView />
    {:else if routerStore.name === "backendDiagnostics"}<BackendDiagnosticsView />
    {:else if routerStore.name === "keyHmac"}<KeyHmacView />
    {:else if routerStore.name === "bootstrapKeys"}<BootstrapKeysView />
    {:else if routerStore.name === "keyRewrap"}<KeyRewrapView />
    {:else if routerStore.name === "wrappedDataKey"}<WrappedDataKeyView />
    {:else if routerStore.name === "keyBatch"}<KeyBatchView />
    {:else if routerStore.name === "sshSign"}<SshSignView />
    {:else if routerStore.name === "keyPublicKey"}<KeyPublicKeyView />
    {:else if routerStore.name === "keyLifecycle"}<KeyLifecycleView />
    {:else if routerStore.name === "tpmPolicyDetail"}<TpmPolicyDetailView />
    {:else if routerStore.name === "tenants"}
      <TenantsView />
    {:else if routerStore.name === "tenantTpm"}<TenantTpmView />
    {:else if routerStore.name === "userDetail"}
      <UserDetailView id={routerStore.params.id ?? ""} tab={routerStore.params.tab} />
    {:else if routerStore.name === "tenantDetail"}
      <TenantDetailView id={routerStore.params.id ?? ""} tab={routerStore.params.tab} />
    {:else if routerStore.name === "passwords"}
      <PasswordsView />
    {:else if routerStore.name === "passwordAccessMode"}<PasswordAccessModeView />
    {:else if routerStore.name === "oidcCredentials"}
      <OidcCredentialsView />
    {:else if routerStore.name === "platform"}
      <PlatformView />
    {:else if routerStore.name === "systemHealth"}<SystemHealthView />
    {:else if routerStore.name === "bootCredentials"}<BootCredentialsView />
    {:else if routerStore.name === "settings"}
      <SettingsView />
    {:else if routerStore.name === "platformSecretNames"}<PlatformSecretNamesView />
    {:else if routerStore.name === "invite"}
      <InviteView tenant={routerStore.params.tenant ?? ""} token={routerStore.params.token ?? ""} />
    {:else if routerStore.name === "login" || routerStore.name === "register"}
      <!-- Already authenticated; send credential screens to the dashboard. -->
      {(navigateTo("/dashboard"), "")}
    {:else if routerStore.name === "tenantEntitlements"}<TenantEntitlementsView />
    {:else}
      <PlaceholderView title="Not found" />
    {/if}
    </RouteGate>
  </AppShell>
{/if}

<ToastContainer />
