package dev.marty.keycloak.flow;

import java.net.URI;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.TreeMap;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.authentication.authenticators.browser.IdentityProviderAuthenticator;
import org.keycloak.constants.AdapterConstants;
import org.keycloak.broker.oidc.OIDCIdentityProviderConfig;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCAdvancedConfigWrapper;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Required admission/completion around the standard Keycloak browser and broker flows. */
final class ManagedFlowAuthenticator extends IdentityProviderAuthenticator {
    static final String INSTANCE = "marty.flow.instance";
    static final String CONTEXT = "marty.flow.context";
    static final String PROVIDER = "marty.flow.provider";
    static final String PROVIDER_CONFIG = "marty.flow.provider-config";
    static final String COMPLETED = "marty.flow.completed";
    static final String SUBJECT = "marty.flow.subject";
    static final String METHOD = "marty.flow.authentication-method";
    static final String NATIVE = "native";
    static final String OPEN_BADGE = "open_badge";
    interface FlowClient {
        FlowBridge.StartResponse start(FlowBridge.StartRequest request) throws Exception;
        FlowBridge.CompleteResponse complete(FlowBridge.CompleteRequest request) throws Exception;
        default FlowBridge.CredentialResponse startCredential(FlowBridge.CredentialRequest request) throws Exception {
            throw new IllegalStateException("Wallet authentication is unavailable");
        }
        default FlowBridge.CredentialResponse readCredential(FlowBridge.CredentialRequest request) throws Exception {
            throw new IllegalStateException("Wallet authentication is unavailable");
        }
        default FlowBridge.CredentialResponse consumeCredential(FlowBridge.CredentialRequest request) throws Exception {
            throw new IllegalStateException("Wallet authentication is unavailable");
        }
        default FlowBridge.CredentialResponse cancelCredential(FlowBridge.CredentialRequest request) throws Exception {
            throw new IllegalStateException("Wallet authentication is unavailable");
        }
    }
    private final boolean completion;
    private FlowClient client;

    ManagedFlowAuthenticator(boolean completion) { this.completion = completion; }
    ManagedFlowAuthenticator(boolean completion, FlowClient client) {
        this.completion = completion;
        this.client = client;
    }

    public void authenticate(AuthenticationFlowContext context) {
        try {
            ManagedIssuerPolicy.requireInstalled(context.getSession(), context.getRealm());
            ManagedIssuerPolicy.requireManagedClient(context.getRealm(), context.getAuthenticationSession().getClient());
            if (client == null) client = FlowBridge.fromEnvironment();
            var auth = context.getAuthenticationSession();
            if (!completion && auth.getAuthNote(INSTANCE) == null) {
                ManagedIssuerSession.clear(auth);
                ManagedCredentialAuthentication.clear(auth);
                auth.removeAuthNote(METHOD);
            }
            var selection = selection(context.getRealm(), auth);
            if (completion) {
                requireAdmitted(context.getRealm(), auth);
                var user = context.getUser();
                if (user == null || !user.isEnabled()) throw new IllegalStateException("Existing user required");
                if (OPEN_BADGE.equals(authenticationMethod(auth))) {
                    ManagedCredentialAuthentication.requireConsumed(context.getRealm(), auth, user);
                }
                boolean completed = isCompleted(context.getRealm(), auth, user);
                String expected = auth.getAuthNote(PROVIDER);
                var broker = SerializedBrokeredIdentityContext.readFromAuthenticationSession(
                        auth, PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT);
                if (expected.isEmpty()) {
                    if (broker != null) throw new IllegalStateException("Unexpected broker");
                } else {
                    if ((broker == null && !completed) || (broker != null
                            && !expected.equals(broker.getIdentityProviderId()))) throw new IllegalStateException("Broker changed");
                    if (!brokerDigest(requireBroker(context, expected, selection.organization_id()))
                            .equals(auth.getAuthNote(PROVIDER_CONFIG))) throw new IllegalStateException("Broker configuration changed");
                }
                if (completed) { context.success(); return; }
                String instance = auth.getAuthNote(INSTANCE);
                var result = client.complete(new FlowBridge.CompleteRequest(
                        instance, selection.authentication_session_id(), user.getId()));
                if (!instance.equals(result.instance_id())) throw new IllegalStateException("Flow mismatch");
                auth.setAuthNote(SUBJECT, user.getId());
                auth.setAuthNote(COMPLETED, instance);
                context.success();
            } else {
                // Browser hints and cookies never select another organization's provider.
                if (auth.getAuthNote(INSTANCE) != null) {
                    requireAdmitted(context.getRealm(), auth);
                    String provider = auth.getAuthNote(PROVIDER);
                    if (OPEN_BADGE.equals(authenticationMethod(auth))) {
                        ManagedCredentialAuthentication.authenticate(context, client);
                    } else if (provider.isEmpty()) {
                        if (hasProviderHint(context)) throw new IllegalStateException("Unexpected provider hint");
                        context.success();
                    } else {
                        if (!brokerDigest(requireBroker(context, provider, selection.organization_id()))
                                .equals(auth.getAuthNote(PROVIDER_CONFIG))) throw new IllegalStateException("Broker configuration changed");
                        redirect(context, provider);
                    }
                    return;
                }
                var result = client.start(selection);
                if (result.instance_id() == null || result.instance_id().isBlank()
                        || result.binding_revision() < 1) throw new IllegalStateException("Flow unavailable");
                String provider = result.identity_provider() == null ? "" : result.identity_provider();
                if (result.authentication_method() == null) throw new IllegalStateException("Managed authentication method required");
                String method = requireMethod(result.authentication_method());
                if (result.identity_provider() != null && provider.isBlank()) throw new IllegalStateException("Invalid broker");
                if (OPEN_BADGE.equals(method) && !provider.isEmpty()) throw new IllegalStateException("Wallet and broker methods are exclusive");
                if (!provider.isEmpty()) auth.setAuthNote(PROVIDER_CONFIG,
                        brokerDigest(requireBroker(context, provider, selection.organization_id())));
                else if (hasProviderHint(context)) throw new IllegalStateException("Unexpected provider hint");
                auth.setAuthNote(INSTANCE, result.instance_id());
                auth.setAuthNote(CONTEXT, FlowBridge.JSON.writeValueAsString(selection));
                auth.setAuthNote(PROVIDER, provider);
                auth.setAuthNote(METHOD, method);
                auth.removeAuthNote(COMPLETED);
                auth.removeAuthNote(SUBJECT);
                if (OPEN_BADGE.equals(method)) ManagedCredentialAuthentication.authenticate(context, client);
                else if (provider.isEmpty()) context.success();
                else redirect(context, provider); // OSS owns upstream state, nonce, code and JWT validation.
            }
        } catch (Exception error) {
            // Never include remote bodies, credentials, tokens or identity claims in errors.
            context.failure(AuthenticationFlowError.ACCESS_DENIED);
        }
    }

    public void action(AuthenticationFlowContext context) {
        try {
            if (completion || !OPEN_BADGE.equals(authenticationMethod(context.getAuthenticationSession()))) {
                throw new IllegalStateException("Wallet continuation is unavailable");
            }
            if (client == null) client = FlowBridge.fromEnvironment();
            ManagedCredentialAuthentication.action(context, client);
        } catch (Exception error) {
            context.failure(AuthenticationFlowError.ACCESS_DENIED);
        }
    }
    public boolean requiresUser() { return completion; }

    static FlowBridge.StartRequest selection(RealmModel realm, AuthenticationSessionModel auth) {
        var client = auth.getClient();
        var gate = realm.getRequiredActionProviderByAlias(ManagedFlowRequiredAction.ID);
        String org = client.getAttribute("marty.organization_id");
        String application = client.getAttribute("marty.application_id");
        String nonce = auth.getClientNote(OIDCLoginProtocol.NONCE_PARAM);
        if (org == null || org.isBlank() || application == null || application.isBlank()
                || nonce == null || nonce.isBlank() || nonce.length() < 16 || nonce.length() > 512
                || gate == null || !gate.isEnabled()
                || !ManagedFlowRequiredAction.ID.equals(gate.getProviderId())
                || client.isDirectAccessGrantsEnabled() || client.isImplicitFlowEnabled()
                || OIDCAdvancedConfigWrapper.fromClientModel(client).getJWTAuthorizationGrantEnabled()
                || !"openid-connect".equals(auth.getProtocol())
                || !"code".equals(auth.getClientNote(OIDCLoginProtocol.RESPONSE_TYPE_PARAM))
                || !OIDCLoginProtocol.PKCE_METHOD_S256.equals(auth.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_METHOD_PARAM))
                || auth.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_PARAM) == null) {
            throw new IllegalStateException("Registered managed OIDC application required");
        }
        String correlation = realm.getId() + ":" + auth.getParentSession().getId() + ":" + auth.getTabId();
        return new FlowBridge.StartRequest(org, application, client.getClientId(), correlation, nonce);
    }

    static void requireAdmitted(RealmModel realm, AuthenticationSessionModel auth) throws Exception {
        String instance = auth.getAuthNote(INSTANCE);
        String frozen = auth.getAuthNote(CONTEXT);
        if (instance == null || instance.isBlank() || frozen == null || auth.getAuthNote(PROVIDER) == null
                || !selection(realm, auth).equals(FlowBridge.JSON.readValue(frozen, FlowBridge.StartRequest.class))) {
            throw new IllegalStateException("Managed authentication context changed");
        }
        if (OPEN_BADGE.equals(authenticationMethod(auth)) && !auth.getAuthNote(PROVIDER).isEmpty()) {
            throw new IllegalStateException("Wallet and broker methods are exclusive");
        }
    }

    static String authenticationMethod(AuthenticationSessionModel auth) {
        return requireMethod(auth.getAuthNote(METHOD));
    }

    static String requireMethod(String method) {
        // Only already-stored native auth/client notes can predate this field.
        // Fresh owner replies must carry the explicit method before admission.
        if (method == null) return NATIVE;
        if (!NATIVE.equals(method) && !OPEN_BADGE.equals(method)) {
            throw new IllegalStateException("Unsupported managed authentication method");
        }
        return method;
    }

    static void clearAdmission(AuthenticationSessionModel auth) {
        for (String note : new String[] {INSTANCE, CONTEXT, PROVIDER, PROVIDER_CONFIG, COMPLETED, SUBJECT, METHOD}) {
            auth.removeAuthNote(note);
        }
        ManagedCredentialAuthentication.clear(auth);
        ManagedIssuerSession.clear(auth);
    }

    static boolean isCompleted(RealmModel realm, AuthenticationSessionModel auth, UserModel user) throws Exception {
        requireAdmitted(realm, auth);
        if (OPEN_BADGE.equals(authenticationMethod(auth))) ManagedCredentialAuthentication.requireConsumed(realm, auth, user);
        return user != null && user.isEnabled()
                && auth.getAuthNote(INSTANCE).equals(auth.getAuthNote(COMPLETED))
                && user.getId().equals(auth.getAuthNote(SUBJECT));
    }

    static void revalidateProvider(KeycloakSession session, RealmModel realm, AuthenticationSessionModel auth) throws Exception {
        String alias = auth.getAuthNote(PROVIDER);
        if (alias == null) throw new IllegalStateException("Managed broker selection required");
        revalidateProvider(session, realm, alias, selection(realm, auth).organization_id(),
                alias.isEmpty() ? "" : auth.getAuthNote(PROVIDER_CONFIG));
    }

    static void revalidateProvider(KeycloakSession session, RealmModel realm, String alias,
            String organization, String expectedDigest) throws Exception {
        if (alias == null || expectedDigest == null
                || (alias.isEmpty() && !expectedDigest.isEmpty())
                || (!alias.isEmpty() && (!expectedDigest.matches("[0-9a-f]{64}")
                    || !brokerDigest(requireBroker(session, realm, alias, organization)).equals(expectedDigest)))) {
            throw new IllegalStateException("Broker configuration changed");
        }
    }

    static boolean hasProviderHint(AuthenticationFlowContext context) {
        String hint = context.getUriInfo().getQueryParameters().getFirst(AdapterConstants.KC_IDP_HINT);
        String saved = context.getAuthenticationSession().getClientNote(AdapterConstants.KC_IDP_HINT);
        return (hint != null && !hint.isEmpty()) || (saved != null && !saved.isEmpty());
    }

    private static IdentityProviderModel requireBroker(AuthenticationFlowContext context, String alias, String organization) {
        return requireBroker(context.getSession(), context.getRealm(), alias, organization);
    }

    private static IdentityProviderModel requireBroker(KeycloakSession session, RealmModel realm, String alias, String organization) {
        IdentityProviderModel provider = session.identityProviders().getByAlias(alias);
        if (!alias.startsWith("org-" + organization + "-") || provider == null || !provider.isEnabled()
                || !"oidc".equals(provider.getProviderId()) || Boolean.TRUE.equals(provider.isLinkOnly())
                || !exactExecution(realm, provider.getFirstBrokerLoginFlowId(),
                        "marty-managed-first-broker", "deny-access-authenticator")
                || !exactExecution(realm, provider.getPostBrokerLoginFlowId(),
                        "marty-managed-post-broker", "marty-flow-completion")) {
            throw new IllegalStateException("Organization broker is not managed");
        }
        requireBrokerConfiguration(new OIDCIdentityProviderConfig(provider));
        return provider;
    }

    static void requireBrokerConfiguration(OIDCIdentityProviderConfig config) {
        // Keycloak's generic broker allows skipping signature/issuer verification
        // and disabling PKCE. Managed authentication requires these checks.
        if (!config.isValidateSignature() || !config.isUseJwksUrl() || config.isDisableNonce()
                || config.isJWTAuthorizationGrantEnabled()
                || !config.isPkceEnabled() || !OIDCLoginProtocol.PKCE_METHOD_S256.equals(config.getPkceMethod())
                || config.getClientId() == null || config.getClientId().isBlank()) {
            throw new IllegalStateException("Validated OIDC broker configuration required");
        }
        URI issuer = httpsEndpoint(config.getIssuer());
        if (issuer.getRawQuery() != null || config.getIssuer().contains(",")) {
            throw new IllegalStateException("One exact OIDC issuer required");
        }
        String forwarded = config.getForwardParameters();
        if ((forwarded != null && !forwarded.isBlank() && !"acr_values".equals(forwarded))
                || httpsEndpoint(config.getAuthorizationUrl()).getRawQuery() != null) {
            throw new IllegalStateException("Broker-generated OAuth parameters required");
        }
        httpsEndpoint(config.getTokenUrl());
        httpsEndpoint(config.getJwksUrl());
        for (String optional : new String[] {config.getUserInfoUrl(), config.getLogoutUrl(), config.getTokenIntrospectionUrl()}) {
            if (optional != null && !optional.isBlank()) httpsEndpoint(optional);
        }
    }

    private static URI httpsEndpoint(String value) {
        if (value == null || value.isBlank()) throw new IllegalStateException("HTTPS OIDC endpoint required");
        URI uri = URI.create(value);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
            throw new IllegalStateException("HTTPS OIDC endpoint required");
        }
        return uri;
    }

    private static String brokerDigest(IdentityProviderModel provider) throws Exception {
        // Only a digest leaves Keycloak's credential owner. Never copy client secrets into Flow.
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(FlowBridge.JSON.writeValueAsBytes(new TreeMap<>(provider.getConfig()))));
    }

    private static boolean exactExecution(RealmModel realm, String id, String alias, String authenticator) {
        if (id == null) return false;
        var flow = realm.getAuthenticationFlowById(id);
        if (flow == null || !alias.equals(flow.getAlias())) return false;
        var executions = realm.getAuthenticationExecutionsStream(id).toList();
        return executions.size() == 1 && !executions.get(0).isAuthenticatorFlow()
                && authenticator.equals(executions.get(0).getAuthenticator())
                && executions.get(0).getRequirement() == AuthenticationExecutionModel.Requirement.REQUIRED;
    }
}
