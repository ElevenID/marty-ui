package dev.marty.keycloak.flow;

import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.keycloak.common.Profile;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.OIDCAdvancedConfigWrapper;

/** The installed realm policy is part of the managed issuer's admission contract. */
final class ManagedIssuerPolicy {
    static final String PROFILE = "marty-managed-issuer";
    static final String POLICY = "marty-managed-issuer";
    static final String EXECUTOR = "marty-flow-issuer";
    static final String MANAGED_BROWSER = "marty-managed-browser-v3";
    static final String NATIVE_METHOD = "marty-managed-native-v3";
    static final String NATIVE_BROWSER = "marty-managed-native-browser-v3";

    private ManagedIssuerPolicy() { }

    static void requireInstalled(KeycloakSession session, RealmModel realm) throws Exception {
        if (realm == null || !realm.isEnabled()
                || !Profile.isFeatureEnabled(Profile.Feature.CLIENT_POLICIES)) {
            throw new IllegalStateException("Managed issuer policy required");
        }
        var profiles = session.clientPolicy().getClientProfiles(realm, false).getProfiles();
        var policies = session.clientPolicy().getClientPolicies(realm, false).getPolicies();
        if (profiles == null || policies == null) throw new IllegalStateException("Managed issuer policy required");
        var selectedProfiles = profiles.stream().filter(value -> PROFILE.equals(value.getName())).toList();
        var selectedPolicies = policies.stream().filter(value -> POLICY.equals(value.getName())).toList();
        if (selectedProfiles.size() != 1 || selectedPolicies.size() != 1) {
            throw new IllegalStateException("Managed issuer policy required");
        }
        var executors = selectedProfiles.get(0).getExecutors();
        var policy = selectedPolicies.get(0);
        var conditions = policy.getConditions();
        if (executors == null || executors.size() != 1
                || !EXECUTOR.equals(executors.get(0).getExecutorProviderId())
                || !emptyConfiguration(executors.get(0).getConfiguration())
                || !Boolean.TRUE.equals(policy.isEnabled())
                || !"STRICT".equals(policy.getMode())
                || !List.of(PROFILE).equals(policy.getProfiles())
                || conditions == null || conditions.size() != 1
                || !"any-client".equals(conditions.get(0).getConditionProviderId())
                || !emptyConfiguration(conditions.get(0).getConfiguration())) {
            throw new IllegalStateException("Managed issuer policy changed");
        }
    }

    private static boolean emptyConfiguration(Object configuration) throws Exception {
        // Keycloak's absent configuration and an explicit empty object have the
        // same defaults. In particular no negative condition or selector is allowed.
        if (configuration == null) return true;
        var value = FlowBridge.JSON.readTree(FlowBridge.JSON.writeValueAsBytes(configuration));
        return value.isObject() && value.isEmpty();
    }

    static void requireManagedClient(RealmModel realm, ClientModel client) {
        var action = realm.getRequiredActionProviderByAlias(ManagedFlowRequiredAction.ID);
        var browser = realm.getBrowserFlow();
        if (client == null || !client.isEnabled() || !client.getRealm().getId().equals(realm.getId())
                || !"openid-connect".equals(client.getProtocol()) || !client.isStandardFlowEnabled()
                || client.isDirectAccessGrantsEnabled() || client.isImplicitFlowEnabled()
                || OIDCAdvancedConfigWrapper.fromClientModel(client).getJWTAuthorizationGrantEnabled()
                || !client.getAuthenticationFlowBindingOverrides().isEmpty()
                || enabledOrUnknown(client, "oauth2.device.authorization.grant.enabled")
                || enabledOrUnknown(client, "oidc.ciba.grant.enabled")
                || enabledOrUnknown(client, "standard.token.exchange.enabled")
                || action == null || !action.isEnabled()
                || !ManagedFlowRequiredAction.ID.equals(action.getProviderId())
                || action.getPriority() != 2000000000
                || browser == null || !MANAGED_BROWSER.equals(browser.getAlias())
                || !browser.isTopLevel() || !"basic-flow".equals(browser.getProviderId())) {
            throw new IllegalStateException("Registered managed OIDC application required");
        }
        canonicalUuid(client.getAttribute("marty.organization_id"));
        String application = client.getAttribute("marty.application_id");
        if (application == null || !application.matches("[a-z0-9][a-z0-9._-]{0,63}")) {
            throw new IllegalStateException("Registered managed OIDC application required");
        }
        bounded(client.getClientId(), 1, 128);
        var rows = realm.getAuthenticationExecutionsStream(browser.getId())
                .sorted(Comparator.comparingInt(AuthenticationExecutionModel::getPriority)).toList();
        if (rows.size() != 3 || !requiredLeaf(rows.get(0), "marty-flow-admission")
                || !rows.get(1).isAuthenticatorFlow()
                || rows.get(1).getRequirement() != AuthenticationExecutionModel.Requirement.CONDITIONAL
                || !requiredLeaf(rows.get(2), "marty-flow-completion")) {
            throw new IllegalStateException("Managed browser flow changed");
        }
        var nativeMethod = realm.getAuthenticationFlowById(rows.get(1).getFlowId());
        if (nativeMethod == null || !NATIVE_METHOD.equals(nativeMethod.getAlias())
                || nativeMethod.isTopLevel() || !"basic-flow".equals(nativeMethod.getProviderId())) {
            throw new IllegalStateException("Managed native method changed");
        }
        var nativeRows = realm.getAuthenticationExecutionsStream(nativeMethod.getId())
                .sorted(Comparator.comparingInt(AuthenticationExecutionModel::getPriority)).toList();
        if (nativeRows.size() != 2 || !requiredLeaf(nativeRows.get(0), ManagedNativeMethodCondition.ID)
                || !nativeRows.get(1).isAuthenticatorFlow()
                || nativeRows.get(1).getRequirement() != AuthenticationExecutionModel.Requirement.REQUIRED) {
            throw new IllegalStateException("Managed native method changed");
        }
        var nativeBrowser = realm.getAuthenticationFlowById(nativeRows.get(1).getFlowId());
        var builtInBrowser = realm.getFlowByAlias("browser");
        if (nativeBrowser == null || !NATIVE_BROWSER.equals(nativeBrowser.getAlias())
                || builtInBrowser == null || !builtInBrowser.isBuiltIn() || !builtInBrowser.isTopLevel()
                || !ownsSubflow(realm, rows.get(1), browser, nativeMethod)
                || !ownsSubflow(realm, nativeRows.get(1), nativeMethod, nativeBrowser)
                || !matchesBrowserCopy(realm, builtInBrowser, nativeBrowser, 0)) {
            throw new IllegalStateException("Managed browser flow changed");
        }
        requireDenyFlow(realm, realm.getDirectGrantFlow());
        requireDenyFlow(realm, realm.getFirstBrokerLoginFlow());
    }

    private static boolean ownsSubflow(RealmModel realm, AuthenticationExecutionModel execution,
            AuthenticationFlowModel parent, AuthenticationFlowModel child) {
        var owner = realm.getAuthenticationExecutionByFlowId(child.getId());
        return owner != null && execution.getId().equals(owner.getId())
                && parent.getId().equals(owner.getParentFlow());
    }

    private static boolean matchesBrowserCopy(RealmModel realm, AuthenticationFlowModel original,
            AuthenticationFlowModel copy, int depth) {
        if (depth > 16 || copy.isBuiltIn() || copy.isTopLevel() || copy.getId().equals(original.getId())
                || !Objects.equals(copy.getProviderId(), original.getProviderId())) {
            return false;
        }
        var originalRows = realm.getAuthenticationExecutionsStream(original.getId())
                .sorted(Comparator.comparingInt(AuthenticationExecutionModel::getPriority)).toList();
        var copiedRows = realm.getAuthenticationExecutionsStream(copy.getId())
                .sorted(Comparator.comparingInt(AuthenticationExecutionModel::getPriority)).toList();
        if (originalRows.size() != copiedRows.size() || (depth == 0 && originalRows.isEmpty())) return false;
        for (int index = 0; index < originalRows.size(); index++) {
            var left = originalRows.get(index);
            var right = copiedRows.get(index);
            if (!copy.getId().equals(right.getParentFlow()) || Objects.equals(left.getId(), right.getId())
                    || left.getRequirement() != right.getRequirement() || left.getPriority() != right.getPriority()
                    || left.isAuthenticatorFlow() != right.isAuthenticatorFlow()
                    || !Objects.equals(left.getAuthenticator(), right.getAuthenticator())
                    || !matchesCopiedConfig(realm, left.getAuthenticatorConfig(), right.getAuthenticatorConfig())) {
                return false;
            }
            if (left.isAuthenticatorFlow()) {
                var originalChild = realm.getAuthenticationFlowById(left.getFlowId());
                var copiedChild = realm.getAuthenticationFlowById(right.getFlowId());
                if (originalChild == null || copiedChild == null
                        || !(NATIVE_BROWSER + " " + originalChild.getAlias()).equals(copiedChild.getAlias())
                        || !ownsSubflow(realm, right, copy, copiedChild)
                        || !matchesBrowserCopy(realm, originalChild, copiedChild, depth + 1)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean matchesCopiedConfig(RealmModel realm, String originalId, String copyId) {
        if (Objects.equals(originalId, copyId)) return true;
        if (originalId == null || copyId == null) return false;
        var original = realm.getAuthenticatorConfigById(originalId);
        var copy = realm.getAuthenticatorConfigById(copyId);
        return original != null && copy != null && Objects.equals(original.getConfig(), copy.getConfig());
    }

    private static boolean enabledOrUnknown(ClientModel client, String name) {
        String value = client.getAttribute(name);
        return value != null && !"false".equals(value);
    }

    private static boolean requiredLeaf(AuthenticationExecutionModel row, String authenticator) {
        return !row.isAuthenticatorFlow() && authenticator.equals(row.getAuthenticator())
                && row.getRequirement() == AuthenticationExecutionModel.Requirement.REQUIRED;
    }

    private static void requireDenyFlow(RealmModel realm, org.keycloak.models.AuthenticationFlowModel flow) {
        if (flow == null || !"marty-managed-first-broker".equals(flow.getAlias())) {
            throw new IllegalStateException("Managed grant restriction changed");
        }
        var rows = realm.getAuthenticationExecutionsStream(flow.getId()).toList();
        if (rows.size() != 1 || !requiredLeaf(rows.get(0), "deny-access-authenticator")) {
            throw new IllegalStateException("Managed grant restriction changed");
        }
    }

    static String bounded(String value, int minimum, int maximum) {
        if (value == null || value.length() < minimum || value.length() > maximum
                || value.chars().anyMatch(character -> character < 33 || character > 126)) {
            throw new IllegalStateException("Invalid managed issuer context");
        }
        return value;
    }

    static String canonicalUuid(String value) {
        bounded(value, 36, 36);
        UUID parsed = UUID.fromString(value);
        if (!parsed.toString().equals(value) || parsed.equals(new UUID(0, 0))) {
            throw new IllegalStateException("Invalid managed issuer context");
        }
        return value;
    }
}
