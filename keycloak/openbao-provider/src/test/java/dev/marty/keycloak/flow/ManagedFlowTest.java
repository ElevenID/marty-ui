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
import java.util.concurrent.Flow;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.UriInfo;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderStorageProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionProviderModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;

class ManagedFlowTest {
    @Test void localAuthenticationRequiresTheSameAdmittedFlowAndExactSubject() throws Exception {
        var s = new Scenario();
        new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
        assertTrue(s.success);
        assertEquals("organization-a", s.bridge.started.organization_id());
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
        assertEquals(2, s.bridge.completions); // Revalidates current membership after required actions.
        s.subject = "other-member";
        s.success = false;
        gate.requiredActionChallenge(s.required);
        assertFalse(s.success);
        assertTrue(s.failed);
    }

    @Test void changedOrganizationApplicationNonceOrTabCannotComplete() {
        for (String field : List.of("marty.organization_id", "marty.application_id", "nonce", "tab")) {
            var s = new Scenario();
            new ManagedFlowAuthenticator(false, s.bridge).authenticate(s.context);
            if (field.startsWith("marty.")) s.attributes.put(field, "changed");
            else if (field.equals("tab")) s.tab = "other-tab";
            else s.clientNotes.put("nonce", "other-nonce");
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
        for (String invalid : List.of("organization", "nonce", "pkce", "direct", "implicit", "gate")) {
            var s = new Scenario();
            switch (invalid) {
                case "organization" -> s.attributes.remove("marty.organization_id");
                case "nonce" -> s.clientNotes.remove("nonce");
                case "pkce" -> s.clientNotes.put("code_challenge_method", "plain");
                case "direct" -> s.direct = true;
                case "implicit" -> s.implicit = true;
                case "gate" -> s.gate.setEnabled(false);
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
            s.notes.put(ManagedFlowAuthenticator.PROVIDER, s.provider.getAlias());
            s.notes.put(ManagedFlowAuthenticator.PROVIDER_CONFIG, HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(FlowBridge.JSON.writeValueAsBytes(Map.of()))));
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
            return new FlowBridge.StartResponse("instance-a", null, 1);
        }
        public FlowBridge.CompleteResponse complete(FlowBridge.CompleteRequest request) {
            completed = request;
            completions++;
            return new FlowBridge.CompleteResponse(responseInstance);
        }
    }

    static final class Scenario {
        final Map<String, String> notes = new HashMap<>();
        final Map<String, String> clientNotes = new HashMap<>(Map.of(
                "nonce", "nonce-0123456789abcdef", "response_type", "code",
                "code_challenge_method", "S256", "code_challenge", "A".repeat(43)));
        final Map<String, String> attributes = new HashMap<>(Map.of(
                "marty.organization_id", "organization-a", "marty.application_id", "oidc-login"));
        final RequiredActionProviderModel gate = new RequiredActionProviderModel();
        final IdentityProviderModel provider = new IdentityProviderModel();
        final Bridge bridge = new Bridge();
        boolean success, failed, triggered, direct, implicit;
        String subject = "member-a", tab = "tab";
        String firstAuthenticator = "deny-access-authenticator";
        AuthenticationExecutionModel.Requirement postRequirement = AuthenticationExecutionModel.Requirement.REQUIRED;
        final ClientModel client = proxy(ClientModel.class, (p, m, a) -> switch (m.getName()) {
            case "getAttribute" -> attributes.get(a[0]);
            case "getClientId" -> "console";
            case "isDirectAccessGrantsEnabled" -> direct;
            case "isImplicitFlowEnabled" -> implicit;
            default -> null;
        });
        final RealmModel realm = proxy(RealmModel.class, (p, m, a) -> switch (m.getName()) {
            case "getRequiredActionProviderByAlias" -> gate;
            case "getId" -> "realm";
            case "isRegistrationEmailAsUsername" -> false;
            case "getAuthenticationFlowById" -> {
                var flow = new AuthenticationFlowModel();
                flow.setAlias(a[0].equals("first") ? "marty-managed-first-broker" : "marty-managed-post-broker");
                yield flow;
            }
            case "getAuthenticationExecutionsStream" -> {
                var execution = new AuthenticationExecutionModel();
                execution.setAuthenticator(a[0].equals("first") ? firstAuthenticator : "marty-flow-completion");
                execution.setRequirement(a[0].equals("first") ? AuthenticationExecutionModel.Requirement.REQUIRED : postRequirement);
                yield java.util.stream.Stream.of(execution);
            }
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
            case "getSession" -> proxy(KeycloakSession.class, (x, method, args) ->
                    proxy(IdentityProviderStorageProvider.class, (y, operation, values) -> provider));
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
            provider.setAlias("org-organization-a-upstream");
            provider.setProviderId("oidc");
            provider.setEnabled(true);
            provider.setFirstBrokerLoginFlowId("first");
            provider.setPostBrokerLoginFlowId("post");
            provider.setConfig(new HashMap<>());
        }
    }

    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler);
    }
}
