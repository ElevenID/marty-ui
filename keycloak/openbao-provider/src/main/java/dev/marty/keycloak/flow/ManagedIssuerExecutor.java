package dev.marty.keycloak.flow;

import org.keycloak.OAuthErrorException;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.representations.RefreshToken;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.TokenRefreshResponseContext;
import org.keycloak.services.clientpolicy.context.TokenResponseContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;

/** Revalidates the Flow owner before Keycloak builds an initial or refreshed token response. */
final class ManagedIssuerExecutor implements ClientPolicyExecutorProvider<ClientPolicyExecutorConfigurationRepresentation> {
    interface IssuerClient {
        FlowBridge.IssuerGrantResponse authorize(FlowBridge.IssuerAuthorizeRequest request) throws Exception;
        FlowBridge.IssuerGrantResponse refresh(FlowBridge.IssuerRefreshRequest request) throws Exception;
    }

    private final KeycloakSession session;
    private IssuerClient client;

    ManagedIssuerExecutor(KeycloakSession session) { this.session = session; }
    ManagedIssuerExecutor(KeycloakSession session, IssuerClient client) {
        this.session = session;
        this.client = client;
    }

    public String getProviderId() { return ManagedIssuerPolicy.EXECUTOR; }
    public Class<ClientPolicyExecutorConfigurationRepresentation> getExecutorConfigurationClass() {
        return ClientPolicyExecutorConfigurationRepresentation.class;
    }

    public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {
        try {
            switch (context.getEvent()) {
                case TOKEN_RESPONSE -> authorize((TokenResponseContext) context);
                case TOKEN_REFRESH_RESPONSE -> refresh((TokenRefreshResponseContext) context);
                case PRE_AUTHORIZATION_REQUEST, PRE_TOKEN_REQUEST ->
                    ManagedIssuerPolicy.requireInstalled(session, session.getContext().getRealm());
                case AUTHORIZATION_REQUEST, PUSHED_AUTHORIZATION_REQUEST, TOKEN_REQUEST, TOKEN_REFRESH -> {
                    ManagedIssuerPolicy.requireInstalled(session, session.getContext().getRealm());
                    ManagedIssuerPolicy.requireManagedClient(session.getContext().getRealm(), session.getContext().getClient());
                }
                // These are actual machine grant events, not an exemption for a
                // human session merely because its client enables service accounts.
                case SERVICE_ACCOUNT_TOKEN_REQUEST, SERVICE_ACCOUNT_TOKEN_RESPONSE -> { }
                // Revocation, logout and administration must remain available even
                // when the owner channel or a managed binding is unavailable.
                case LOGOUT_REQUEST, SAML_LOGOUT_REQUEST, TOKEN_REVOKE, TOKEN_REVOKE_RESPONSE,
                        TOKEN_INTROSPECT, USERINFO_REQUEST, REGISTER, REGISTERED, UPDATE, UPDATED,
                        UNREGISTER, VIEW, REGISTER_NODE, REGISTER_PROTOCOL_MAPPER,
                        UPDATE_PROTOCOL_MAPPER, UNREGISTER_PROTOCOL_MAPPER -> { }
                // Device, CIBA, implicit, password, JWT bearer, token exchange,
                // broker token APIs and SAML have no qualified human Flow adapter.
                default -> throw new IllegalStateException("Unsupported managed issuer grant");
            }
        } catch (Exception error) {
            // Do not disclose Flow responses, claims, session IDs, tokens or remote errors.
            String code = switch (context.getEvent()) {
                case TOKEN_RESPONSE, TOKEN_REQUEST, TOKEN_REFRESH, TOKEN_REFRESH_RESPONSE -> OAuthErrorException.INVALID_GRANT;
                default -> OAuthErrorException.INVALID_REQUEST;
            };
            throw new ClientPolicyException(code, "Managed organization authentication is unavailable");
        }
    }

    private void authorize(TokenResponseContext context) throws Exception {
        var clientSession = context.getClientSession();
        if (context.getClientSessionContext().isOfflineTokenRequested()) {
            throw new IllegalStateException("Offline human grants are not supported");
        }
        // The parsed code is Keycloak's validated, one-use authorization code.
        // Comparing its nonce also rejects a concurrent tab replacing client notes.
        String nonce = context.getParseResult().getCodeData().getNonce();
        var admission = ManagedIssuerSession.admitted(session, clientSession, nonce);
        var request = ManagedIssuerSession.request(admission, clientSession);
        var result = owner().authorize(request);
        requireResponse(result, request.instance_id(), null);
        if (!request.equals(ManagedIssuerSession.request(
                ManagedIssuerSession.admitted(session, clientSession, nonce), clientSession))) {
            throw new IllegalStateException("Issuer admission changed");
        }
        bindRefreshInstance(context.getAccessTokenResponseBuilder().getRefreshToken(), request.instance_id());
        clientSession.setNote(ManagedIssuerSession.GRANT_SCOPE, FlowBridge.JSON.writeValueAsString(request));
        clientSession.setNote(ManagedIssuerSession.GRANT, result.grant_id());
    }

    private void refresh(TokenRefreshResponseContext context) throws Exception {
        var clientSession = context.getClientSession();
        var responseContext = context.getAccessTokenResponseBuilder().getClientSessionCtx();
        if (responseContext.isOfflineTokenRequested()) {
            throw new IllegalStateException("Offline human grants are not supported");
        }
        // Keycloak restores this attribute from the already-verified old
        // refresh token. For managed refresh tokens it carries the Flow instance.
        String instance = responseContext.getAttribute(OIDCLoginProtocol.NONCE_PARAM, String.class);
        var admission = ManagedIssuerSession.admittedForRefresh(session, clientSession, instance);
        var scope = ManagedIssuerSession.request(admission, clientSession);
        String grant = ManagedIssuerPolicy.canonicalUuid(clientSession.getNote(ManagedIssuerSession.GRANT));
        requireGrantScope(clientSession, scope);
        var request = new FlowBridge.IssuerRefreshRequest(scope.instance_id(), scope.organization_id(),
                scope.application_id(), scope.client_id(), scope.authentication_session_id(), scope.subject(),
                scope.authenticated_client_session_id(), scope.user_session_id(), grant);
        var result = owner().refresh(request);
        requireResponse(result, scope.instance_id(), grant);
        if (!scope.equals(ManagedIssuerSession.request(
                ManagedIssuerSession.admittedForRefresh(session, clientSession, instance), clientSession))
                || !grant.equals(clientSession.getNote(ManagedIssuerSession.GRANT))) {
            throw new IllegalStateException("Issuer grant changed");
        }
        requireGrantScope(clientSession, scope);
        var builder = context.getAccessTokenResponseBuilder();
        bindRefreshInstance(builder.getRefreshToken(), instance);
        // Keycloak may propagate the internal refresh binding while constructing
        // new tokens. Preserve the original OIDC nonce in any client-visible claim.
        if (builder.getIdToken() != null) {
            builder.getIdToken().setNonce(admission.selection().nonce());
        }
        if (builder.getAccessToken() != null && instance.equals(builder.getAccessToken().getNonce())) {
            builder.getAccessToken().setNonce(admission.selection().nonce());
        }
        responseContext.setAttribute(OIDCLoginProtocol.NONCE_PARAM, admission.selection().nonce());
    }

    static void bindRefreshInstance(RefreshToken successor, String instance) {
        if (successor == null) return;
        // A client can repeat its OIDC nonce. The server-owned Flow instance
        // distinguishes later sign-ins even when Keycloak reuses the client session.
        successor.setNonce(ManagedIssuerPolicy.canonicalUuid(instance));
    }

    private IssuerClient owner() throws Exception {
        if (client == null) client = FlowBridge.fromEnvironment();
        return client;
    }

    private static void requireGrantScope(AuthenticatedClientSessionModel clientSession,
            FlowBridge.IssuerAuthorizeRequest scope) throws Exception {
        String encoded = clientSession.getNote(ManagedIssuerSession.GRANT_SCOPE);
        if (encoded == null || encoded.length() > 4096
                || !scope.equals(FlowBridge.JSON.readValue(encoded, FlowBridge.IssuerAuthorizeRequest.class))) {
            throw new IllegalStateException("Managed issuer grant required");
        }
    }

    private static void requireResponse(FlowBridge.IssuerGrantResponse response,
            String instance, String grant) {
        if (response == null || !instance.equals(response.instance_id())
                || (grant != null && !grant.equals(response.grant_id()))) {
            throw new IllegalStateException("Managed issuer grant mismatch");
        }
        ManagedIssuerPolicy.canonicalUuid(response.grant_id());
    }
}
