package dev.marty.keycloak.flow;

import static org.junit.jupiter.api.Assertions.*;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Flow;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.UriInfo;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.common.Profile;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.broker.oidc.OIDCIdentityProviderConfig;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionProviderModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.RefreshToken;
import org.keycloak.representations.idm.ClientPoliciesRepresentation;
import org.keycloak.representations.idm.ClientPolicyConditionRepresentation;
import org.keycloak.representations.idm.ClientPolicyExecutorRepresentation;
import org.keycloak.representations.idm.ClientPolicyRepresentation;
import org.keycloak.representations.idm.ClientProfileRepresentation;
import org.keycloak.representations.idm.ClientProfilesRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;

class ManagedFlowTest {
    private static final String ORGANIZATION = "da712137-bbc3-4da3-ac52-ef77846941e1";
    @BeforeAll static void initializeKeycloakFeatures() {
        Profile.defaults();
    }

    @AfterAll static void resetKeycloakFeatures() {
        Profile.reset();
    }

    @Test void localAuthenticationRequiresTheSameAdmittedFlowAndExactSubject() throws Exception {
        var s = new Scenario();
        ManagedIssuerPolicy.requireInstalled(s.context.getSession(), s.realm);
        ManagedIssuerPolicy.requireManagedClient(s.realm, s.client);
        new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
        assertTrue(s.success);
        assertEquals(ORGANIZATION, s.bridge.started.organization_id());
        assertEquals("oidc-login", s.bridge.started.application_id());
        assertEquals("console", s.bridge.started.client_id());
        assertEquals("realm:root:tab", s.bridge.started.authentication_session_id());
        var completion = new ManagedFlowAuthenticator(true, s.bridge);
        completion.authenticate(s.context);
        assertFalse(s.failed);
        assertEquals("member-a", s.bridge.completed.subject());
        assertEquals(1, s.bridge.completions);
        completion.authenticate(s.context); // A broker/tail repeat cannot finish another instance.
        assertEquals(1, s.bridge.completions);
        assertTrue(ManagedFlowAuthenticator.isCompleted(s.realm, s.auth, s.user));
        var gate = new ManagedFlowRequiredAction(s.bridge);
        gate.evaluateTriggers(s.required);
        assertTrue(s.triggered);
        s.success = false;
        gate.requiredActionChallenge(s.required);
        assertTrue(s.success);
        assertNotNull(s.clientNotes.get(ManagedIssuerSession.CONTEXT));
        assertEquals(2, s.bridge.completions); // Revalidates current membership after required actions.
        s.subject = "other-member";
        s.success = false;
        gate.requiredActionChallenge(s.required);
        assertFalse(s.success);
        assertTrue(s.failed);
    }

    @Test void successfulRequiredActionDoesNotRequeueItselfInTheSameRequest() {
        var s = new Scenario();
        new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
        new ManagedFlowAuthenticator(true, s.bridge).authenticate(s.context);
        var gate = new ManagedFlowRequiredAction(s.bridge);
        gate.evaluateTriggers(s.required);
        assertTrue(s.triggered);
        gate.requiredActionChallenge(s.required);
        assertTrue(s.success);
        assertEquals(2, s.bridge.completions);

        s.triggered = false;
        gate.evaluateTriggers(s.required);
        assertFalse(s.triggered);
        assertEquals(2, s.bridge.completions);

        s.subject = "other-member";
        gate.evaluateTriggers(s.required);
        assertTrue(s.triggered);
        s.subject = "member-a";

        s.triggered = false;
        s.requestAttributes.clear();
        gate.evaluateTriggers(s.required);
        assertTrue(s.triggered);
        gate.requiredActionChallenge(s.required);
        assertEquals(3, s.bridge.completions);
    }

    @Test void managedRefreshSuccessorsCarryTheServerFlowInstance() {
        var access = new AccessToken();
        access.setNonce("repeatable-client-nonce");
        var initial = new RefreshToken(access, null, "default");
        var rotated = new RefreshToken(access, null, "default");
        String instance = "1c2777dd-dddb-4386-a08b-15e128596e2d";

        ManagedIssuerExecutor.bindRefreshInstance(initial, instance);
        ManagedIssuerExecutor.bindRefreshInstance(rotated, initial.getNonce());
        assertEquals(instance, rotated.getNonce());
        assertEquals("repeatable-client-nonce", access.getNonce());
        assertThrows(IllegalStateException.class, () ->
                ManagedIssuerExecutor.bindRefreshInstance(rotated, "repeatable-client-nonce"));
        assertEquals(instance, rotated.getNonce());
    }

    @Test void browserSubmissionUsesOnlyTheOwnedCopyOfTheBuiltInBrowser() {
        var healthy = new Scenario();
        assertDoesNotThrow(() -> ManagedIssuerPolicy.requireManagedClient(healthy.realm, healthy.client));
        var shared = new Scenario();
        shared.useSharedBrowser = true;
        assertThrows(IllegalStateException.class, () -> ManagedIssuerPolicy.requireManagedClient(shared.realm, shared.client));
        var changed = new Scenario();
        changed.removeCopiedPasswordCheck = true;
        assertThrows(IllegalStateException.class, () -> ManagedIssuerPolicy.requireManagedClient(changed.realm, changed.client));
    }

    @Test void changedOrganizationApplicationNonceOrTabCannotComplete() {
        for (String field : List.of("marty.organization_id", "marty.application_id", "nonce", "tab")) {
            var s = new Scenario();
            new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
            assertTrue(s.success, field);
            switch (field) {
                case "marty.organization_id" ->
                        s.attributes.put(field, "62477d7c-345d-4895-9a48-457c2372c8a1");
                case "marty.application_id" -> s.attributes.put(field, "changed");
                case "tab" -> s.tab = "other-tab";
                case "nonce" -> s.clientNotes.put("nonce", "other-nonce");
                default -> throw new AssertionError(field);
            }
            s.success = false;
            new ManagedFlowAuthenticator(true, s.bridge).authenticate(s.context);
            assertFalse(s.success, field);
            assertTrue(s.failed, field);
            assertEquals(0, s.bridge.completions, field);
        }
    }

    @Test void cookieBrokerAndActionTokenShortcutsCannotIssueWithoutAdmission() {
        var s = new Scenario();
        new ManagedFlowAuthenticator(true, s.bridge).authenticate(s.context);
        assertTrue(s.failed);
        assertEquals(0, s.bridge.completions);
        s.failed = false;
        new ManagedFlowRequiredAction().requiredActionChallenge(s.required);
        assertTrue(s.failed);
        assertFalse(s.success);
    }

    @Test void unregisteredClientsMissingNonceAndAlternateGrantsAreRejectedBeforeAdmission() {
        for (String invalid : List.of("organization", "nonce", "pkce", "direct", "implicit", "jwt-grant", "gate", "issuer-policy")) {
            var s = new Scenario();
            switch (invalid) {
                case "organization" -> s.attributes.remove("marty.organization_id");
                case "nonce" -> s.clientNotes.remove("nonce");
                case "pkce" -> s.clientNotes.put("code_challenge_method", "plain");
                case "direct" -> s.direct = true;
                case "implicit" -> s.implicit = true;
                case "jwt-grant" -> s.attributes.put("oauth2.jwt.authorization.grant.enabled", "true");
                case "gate" -> s.gate.setEnabled(false);
                case "issuer-policy" -> s.issuerPolicyEnabled = false;
            }
            new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
            assertTrue(s.failed, invalid);
            assertNull(s.bridge.started, invalid);
        }
    }

    @Test void mismatchedCompletionResponseCannotSetIssuanceEvidence() {
        var s = new Scenario();
        new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
        s.bridge.responseInstance = "other-instance";
        new ManagedFlowAuthenticator(true, s.bridge).authenticate(s.context);
        assertTrue(s.failed);
        assertNull(s.notes.get(ManagedFlowAuthenticator.COMPLETED));
    }

    @Test void brokerCompletionRequiresTheAdmittedProviderAndUnchangedConfiguration() throws Exception {
        for (String variation : List.of("valid", "different-provider", "changed-config", "auto-link", "optional-completion")) {
            var s = new Scenario();
            new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
            assertTrue(s.success, variation);
            s.notes.put(ManagedFlowAuthenticator.PROVIDER, s.provider.getAlias());
            s.notes.put(ManagedFlowAuthenticator.PROVIDER_CONFIG, HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(FlowBridge.JSON.writeValueAsBytes(new TreeMap<>(s.provider.getConfig())))));
            var broker = new SerializedBrokeredIdentityContext();
            broker.setIdentityProviderId(variation.equals("different-provider") ? "org-other-idp" : s.provider.getAlias());
            broker.saveToAuthenticationSession(s.auth, PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT);
            if (variation.equals("changed-config")) s.provider.getConfig().put("issuer", "https://changed.example");
            if (variation.equals("auto-link")) s.firstAuthenticator = "idp-auto-link";
            if (variation.equals("optional-completion")) s.postRequirement = AuthenticationExecutionModel.Requirement.ALTERNATIVE;
            if (variation.equals("valid")) {
                assertEquals(s.provider.getAlias(), SerializedBrokeredIdentityContext.readFromAuthenticationSession(
                        s.auth, PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT).getIdentityProviderId());
                ManagedFlowAuthenticator.revalidateProvider(s.context.getSession(), s.realm, s.auth);
                ManagedFlowAuthenticator.requireAdmitted(s.realm, s.auth);
            }
            s.success = false;
            new ManagedFlowAuthenticator(true, s.bridge).authenticate(s.context);
            assertEquals(variation.equals("valid"), s.success, variation);
            assertEquals(variation.equals("valid") ? 1 : 0, s.bridge.completions, variation);
        }
    }

    @Test void genericBrokerDefaultsCannotDisableManagedTokenValidation() {
        var defaults = new OIDCIdentityProviderConfig();
        assertFalse(defaults.isValidateSignature());
        assertFalse(defaults.isPkceEnabled());
        assertNull(defaults.getIssuer());
        assertThrows(IllegalStateException.class,
                () -> ManagedFlowAuthenticator.requireBrokerConfiguration(defaults));
    }

    @Test void upstreamBrokerRequiresSignatureSingleIssuerNonceS256AndHttps() {
        var valid = new Scenario().provider;
        assertDoesNotThrow(() -> ManagedFlowAuthenticator.requireBrokerConfiguration(valid));
        for (String missing : List.of("validateSignature", "useJwksUrl", "issuer", "jwksUrl",
                "authorizationUrl", "tokenUrl", "pkceEnabled", "pkceMethod", "clientId")) {
            var provider = new Scenario().provider;
            provider.getConfig().remove(missing);
            assertThrows(RuntimeException.class,
                    () -> ManagedFlowAuthenticator.requireBrokerConfiguration(provider), missing);
        }
        for (var invalid : Map.ofEntries(
                Map.entry("validateSignature", "false"),
                Map.entry("useJwksUrl", "false"),
                Map.entry("disableNonce", "true"),
                Map.entry("jwtAuthorizationGrantEnabled", "true"),
                Map.entry("pkceEnabled", "false"),
                Map.entry("pkceMethod", "plain"),
                Map.entry("clientId", " "),
                Map.entry("issuer", "https://issuer.example,https://another.example"),
                Map.entry("jwksUrl", "http://issuer.example/jwks"),
                Map.entry("authorizationUrl", "http://issuer.example/authorize"),
                Map.entry("tokenUrl", "http://issuer.example/token"),
                Map.entry("userInfoUrl", "http://issuer.example/userinfo"),
                Map.entry("logoutUrl", "http://issuer.example/logout"),
                Map.entry("tokenIntrospectionUrl", "http://issuer.example/introspect")
        ).entrySet()) {
            var provider = new Scenario().provider;
            provider.getConfig().put(invalid.getKey(), invalid.getValue());
            assertThrows(RuntimeException.class,
                    () -> ManagedFlowAuthenticator.requireBrokerConfiguration(provider), invalid.getKey());
        }
        for (String forwarded : List.of("nonce", "state", "client_id", "redirect_uri", "response_type",
                "code_challenge", "code_challenge_method", "acr_values,nonce")) {
            var provider = new Scenario().provider;
            provider.setForwardParameters(forwarded);
            assertThrows(IllegalStateException.class,
                    () -> ManagedFlowAuthenticator.requireBrokerConfiguration(provider), forwarded);
        }
        var configured = new Scenario().provider;
        configured.setForwardParameters("acr_values");
        assertDoesNotThrow(() -> ManagedFlowAuthenticator.requireBrokerConfiguration(configured));
        configured.setAuthorizationUrl("https://issuer.example/authorize?client_id=another-client");
        assertThrows(IllegalStateException.class,
                () -> ManagedFlowAuthenticator.requireBrokerConfiguration(configured));
        for (String issuer : List.of("", "http://issuer.example", "https://issuer.example?tenant=a",
                "https://issuer.example#tenant", "https://user:password@issuer.example", "/issuer")) {
            var provider = new Scenario().provider;
            provider.setIssuer(issuer);
            assertThrows(RuntimeException.class,
                    () -> ManagedFlowAuthenticator.requireBrokerConfiguration(provider), issuer);
        }
    }

    @Test void flowResponsesRejectAmbiguityAndBoundStreamedBytes() throws Exception {
        for (String invalid : List.of(
                "{\"instance_id\":\"a\",\"instance_id\":\"b\"}",
                "{\"instance_id\":\"a\"}{}",
                "{\"instance_id\":\"a\",\"subject\":\"injected\"}")) {
            assertThrows(Exception.class, () -> FlowBridge.JSON.readValue(invalid, FlowBridge.CompleteResponse.class));
        }
        var subscriber = new FlowBridge.BoundedBody();
        boolean[] cancelled = {false};
        subscriber.onSubscribe(new Flow.Subscription() {
            public void request(long count) { }
            public void cancel() { cancelled[0] = true; }
        });
        subscriber.onNext(List.of(ByteBuffer.wrap(new byte[16384])));
        subscriber.onNext(List.of(ByteBuffer.wrap(new byte[1])));
        assertTrue(cancelled[0]);
        assertTrue(subscriber.getBody().toCompletableFuture().isCompletedExceptionally());
    }

    static final class Bridge implements ManagedFlowAuthenticator.FlowClient {
        FlowBridge.StartRequest started;
        FlowBridge.CompleteRequest completed;
        int completions;
        String responseInstance = "instance-a";
        public FlowBridge.StartResponse start(FlowBridge.StartRequest request) {
            started = request;
            return new FlowBridge.StartResponse("instance-a", null, 1, ManagedFlowAuthenticator.NATIVE);
        }
        public FlowBridge.CompleteResponse complete(FlowBridge.CompleteRequest request) {
            completed = request;
            completions++;
            return new FlowBridge.CompleteResponse(responseInstance);
        }
    }

    static final class Scenario {
        final Map<String, String> notes = new HashMap<>();
        final Map<String, Object> requestAttributes = new HashMap<>();
        final Map<String, String> clientNotes = new HashMap<>(Map.of(
                "nonce", "nonce-0123456789abcdef", "response_type", "code",
                "code_challenge_method", "S256", "code_challenge", "A".repeat(43)));
        final Map<String, String> attributes = new HashMap<>(Map.of(
                "marty.organization_id", ORGANIZATION, "marty.application_id", "oidc-login"));
        final RequiredActionProviderModel gate = new RequiredActionProviderModel();
        final OIDCIdentityProviderConfig provider = new OIDCIdentityProviderConfig();
        final Bridge bridge = new Bridge();
        boolean success, failed, triggered, direct, implicit;
        String subject = "member-a", tab = "tab";
        String firstAuthenticator = "deny-access-authenticator";
        AuthenticationExecutionModel.Requirement postRequirement = AuthenticationExecutionModel.Requirement.REQUIRED;
        boolean issuerPolicyEnabled = true;
        boolean useSharedBrowser, removeCopiedPasswordCheck;
        final RealmModel realm = proxy(RealmModel.class, (p, m, a) -> switch (m.getName()) {
            case "getRequiredActionProviderByAlias" -> gate;
            case "getId" -> "realm";
            case "isEnabled" -> true;
            case "isRegistrationEmailAsUsername" -> false;
            case "getBrowserFlow" -> flow("managed-browser");
            case "getDirectGrantFlow", "getFirstBrokerLoginFlow" -> flow("first");
            case "getFlowByAlias" -> "browser".equals(a[0]) ? flow("browser") : null;
            case "getAuthenticationFlowById" -> flow((String) a[0]);
            case "getAuthenticationExecutionByFlowId" -> owningExecution((String) a[0]);
            case "getAuthenticationExecutionsStream" -> executions((String) a[0]).stream();
            default -> null;
        });
        final ClientModel client = proxy(ClientModel.class, (p, m, a) -> switch (m.getName()) {
            case "getAttribute" -> attributes.get(a[0]);
            case "getClientId" -> "console";
            case "getId" -> "managed-console";
            case "getRealm" -> realm;
            case "getProtocol" -> "openid-connect";
            case "isEnabled", "isStandardFlowEnabled" -> true;
            case "getAuthenticationFlowBindingOverrides" -> Map.of();
            case "isDirectAccessGrantsEnabled" -> direct;
            case "isImplicitFlowEnabled" -> implicit;
            default -> null;
        });
        final UserModel user = proxy(UserModel.class, (p, m, a) -> switch (m.getName()) {
            case "getId" -> subject;
            case "isEnabled" -> true;
            default -> null;
        });
        final AuthenticationSessionModel auth = proxy(AuthenticationSessionModel.class, (p, m, a) -> switch (m.getName()) {
            case "getClient" -> client;
            case "getRealm" -> realm;
            case "getProtocol" -> "openid-connect";
            case "getParentSession" -> proxy(RootAuthenticationSessionModel.class, (x, method, args) -> "root");
            case "getTabId" -> tab;
            case "getClientNote" -> clientNotes.get(a[0]);
            case "setClientNote" -> clientNotes.put((String) a[0], (String) a[1]);
            case "removeClientNote" -> clientNotes.remove(a[0]);
            case "getAuthNote" -> notes.get(a[0]);
            case "setAuthNote" -> notes.put((String) a[0], (String) a[1]);
            case "removeAuthNote" -> notes.remove(a[0]);
            case "addRequiredAction" -> { triggered = ManagedFlowRequiredAction.ID.equals(a[0]); yield null; }
            default -> null;
        });
        final InvocationHandler calls = (p, m, a) -> switch (m.getName()) {
            case "getAuthenticationSession" -> auth;
            case "getRealm" -> realm;
            case "getUser" -> user;
            case "getSession" -> proxy(KeycloakSession.class, (x, method, args) -> switch (method.getName()) {
                case "getAttribute" -> requestAttributes.get(args[0]);
                case "setAttribute" -> { requestAttributes.put((String) args[0], args[1]); yield null; }
                case "removeAttribute" -> requestAttributes.remove(args[0]);
                case "clientPolicy" -> proxy(ClientPolicyManager.class, (y, operation, values) ->
                        switch (operation.getName()) {
                            case "getClientProfiles" -> issuerProfiles();
                            case "getClientPolicies" -> issuerPolicies();
                            default -> null;
                        });
                case "identityProviders" -> proxy(IdentityProviderStorageProvider.class, (y, operation, values) -> provider);
                default -> null;
            });
            case "getUriInfo" -> proxy(UriInfo.class, (x, method, args) -> new MultivaluedHashMap<>());
            case "success" -> { success = true; yield null; }
            case "failure" -> { failed = true; yield null; }
            default -> null;
        };
        final AuthenticationFlowContext context = proxy(AuthenticationFlowContext.class, calls);
        final RequiredActionContext required = proxy(RequiredActionContext.class, calls);
        Scenario() {
            gate.setEnabled(true);
            gate.setProviderId(ManagedFlowRequiredAction.ID);
            gate.setPriority(2000000000);
            provider.setAlias("org-" + ORGANIZATION + "-upstream");
            provider.setProviderId("oidc");
            provider.setEnabled(true);
            provider.setFirstBrokerLoginFlowId("first");
            provider.setPostBrokerLoginFlowId("post");
            provider.setValidateSignature(true);
            provider.setUseJwksUrl(true);
            provider.setIssuer("https://issuer.example");
            provider.setAuthorizationUrl("https://issuer.example/authorize");
            provider.setTokenUrl("https://issuer.example/token");
            provider.setJwksUrl("https://issuer.example/jwks");
            provider.setClientId("broker-client");
            provider.setPkceEnabled(true);
            provider.setPkceMethod("S256");
        }

        private AuthenticationFlowModel flow(String id) {
            var model = new AuthenticationFlowModel();
            model.setId(id);
            model.setAlias(switch (id) {
                case "managed-browser" -> ManagedIssuerPolicy.MANAGED_BROWSER;
                case "native" -> ManagedIssuerPolicy.NATIVE_METHOD;
                case "browser" -> "browser";
                case "forms" -> "browser forms";
                case "native-browser" -> ManagedIssuerPolicy.NATIVE_BROWSER;
                case "native-forms" -> ManagedIssuerPolicy.NATIVE_BROWSER + " browser forms";
                case "first" -> "marty-managed-first-broker";
                case "post" -> "marty-managed-post-broker";
                default -> throw new IllegalArgumentException(id);
            });
            model.setProviderId("basic-flow");
            model.setTopLevel(List.of("browser", "managed-browser", "first", "post").contains(id));
            model.setBuiltIn(List.of("browser", "forms").contains(id));
            return model;
        }

        private List<AuthenticationExecutionModel> executions(String id) {
            var required = AuthenticationExecutionModel.Requirement.REQUIRED;
            var alternative = AuthenticationExecutionModel.Requirement.ALTERNATIVE;
            var executions = switch (id) {
                case "managed-browser" -> List.of(execution("marty-flow-admission", null, required, 0),
                        execution(null, "native", AuthenticationExecutionModel.Requirement.CONDITIONAL, 1),
                        execution("marty-flow-completion", null, required, 2));
                case "native" -> List.of(execution(ManagedNativeMethodCondition.ID, null, required, 0),
                        execution(null, useSharedBrowser ? "browser" : "native-browser", required, 1));
                case "browser" -> List.of(execution("auth-cookie", null, alternative, 0),
                        execution(null, "forms", alternative, 1));
                case "native-browser" -> List.of(execution("auth-cookie", null, alternative, 0),
                        execution(null, "native-forms", alternative, 1));
                case "forms" -> List.of(execution("auth-username-password-form", null, required, 0));
                case "native-forms" -> List.of(execution(
                        removeCopiedPasswordCheck ? "auth-cookie" : "auth-username-password-form", null, required, 0));
                case "first" -> List.of(execution(firstAuthenticator, null, required, 0));
                case "post" -> List.of(execution("marty-flow-completion", null, postRequirement, 0));
                default -> throw new IllegalArgumentException(id);
            };
            for (var execution : executions) {
                execution.setParentFlow(id);
                execution.setId(id + "-" + execution.getPriority());
            }
            return executions;
        }

        private AuthenticationExecutionModel owningExecution(String childId) {
            return List.of("managed-browser", "native", "browser", "native-browser").stream()
                    .flatMap(id -> executions(id).stream())
                    .filter(row -> childId.equals(row.getFlowId())).findFirst().orElse(null);
        }

        private static AuthenticationExecutionModel execution(String authenticator, String flow,
                AuthenticationExecutionModel.Requirement requirement, int priority) {
            var model = new AuthenticationExecutionModel();
            model.setAuthenticator(authenticator);
            model.setFlowId(flow);
            model.setAuthenticatorFlow(flow != null);
            model.setRequirement(requirement);
            model.setPriority(priority);
            return model;
        }

        private static ClientProfilesRepresentation issuerProfiles() {
            var executor = new ClientPolicyExecutorRepresentation();
            executor.setExecutorProviderId("marty-flow-issuer");
            var profile = new ClientProfileRepresentation();
            profile.setName("marty-managed-issuer");
            profile.setExecutors(List.of(executor));
            var profiles = new ClientProfilesRepresentation();
            profiles.setProfiles(List.of(profile));
            return profiles;
        }

        private ClientPoliciesRepresentation issuerPolicies() {
            var condition = new ClientPolicyConditionRepresentation();
            condition.setConditionProviderId("any-client");
            var policy = new ClientPolicyRepresentation();
            policy.setName("marty-managed-issuer");
            policy.setEnabled(issuerPolicyEnabled);
            policy.setMode("STRICT");
            policy.setConditions(List.of(condition));
            policy.setProfiles(List.of("marty-managed-issuer"));
            var policies = new ClientPoliciesRepresentation();
            policies.setPolicies(List.of(policy));
            return policies;
        }
    }

    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler);
    }
}
