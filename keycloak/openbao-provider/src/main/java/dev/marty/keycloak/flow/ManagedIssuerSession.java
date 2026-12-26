package dev.marty.keycloak.flow;

import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Server-owned, client-scoped evidence transferred by Keycloak after authentication. */
final class ManagedIssuerSession {
    static final String CONTEXT = "marty.flow.issuer.context";
    static final String GRANT = "marty.flow.issuer.grant";
    static final String GRANT_SCOPE = "marty.flow.issuer.grant-scope";

    private ManagedIssuerSession() { }

    static void clear(AuthenticationSessionModel auth) {
        auth.removeClientNote(CONTEXT);
        auth.removeClientNote(GRANT);
        auth.removeClientNote(GRANT_SCOPE);
    }

    static void promote(KeycloakSession session, RealmModel realm,
            AuthenticationSessionModel auth, UserModel user) throws Exception {
        ManagedIssuerPolicy.requireInstalled(session, realm);
        ManagedIssuerPolicy.requireManagedClient(realm, auth.getClient());
        if (!ManagedFlowAuthenticator.isCompleted(realm, auth, user)
                || user.getServiceAccountClientLink() != null) {
            throw new IllegalStateException("Completed human authentication required");
        }
        ManagedFlowAuthenticator.revalidateProvider(session, realm, auth);
        String provider = auth.getAuthNote(ManagedFlowAuthenticator.PROVIDER);
        String method = ManagedFlowAuthenticator.authenticationMethod(auth);
        Admission admission = new Admission(
                auth.getAuthNote(ManagedFlowAuthenticator.INSTANCE),
                ManagedFlowAuthenticator.selection(realm, auth), user.getId(), realm.getId(),
                auth.getClient().getId(), provider,
                provider.isEmpty() ? "" : auth.getAuthNote(ManagedFlowAuthenticator.PROVIDER_CONFIG),
                method, ManagedFlowAuthenticator.OPEN_BADGE.equals(method)
                        ? ManagedIssuerPolicy.canonicalUuid(auth.getAuthNote(ManagedCredentialAuthentication.CHILD)) : null);
        // TokenManager.attachAuthenticationSession copies client notes into this
        // client's authenticated session. Never use user-session-wide notes.
        auth.setClientNote(CONTEXT, FlowBridge.JSON.writeValueAsString(admission));
        // Explicit empty values also replace old notes on a reused client session.
        // An older refresh family must not inherit a newly completed login.
        auth.setClientNote(GRANT, "");
        auth.setClientNote(GRANT_SCOPE, "");
    }

    static Admission admitted(KeycloakSession session, AuthenticatedClientSessionModel clientSession,
            String verifiedNonce) throws Exception {
        return admitted(session, clientSession, verifiedNonce, false);
    }

    static Admission admittedForRefresh(KeycloakSession session, AuthenticatedClientSessionModel clientSession,
            String verifiedInstance) throws Exception {
        return admitted(session, clientSession, verifiedInstance, true);
    }

    private static Admission admitted(KeycloakSession session, AuthenticatedClientSessionModel clientSession,
            String verifiedBinding, boolean refresh) throws Exception {
        RealmModel realm = session.getContext().getRealm();
        ManagedIssuerPolicy.requireInstalled(session, realm);
        if (clientSession == null || clientSession.getUserSession() == null) {
            throw new IllegalStateException("Authenticated client session required");
        }
        var client = clientSession.getClient();
        var userSession = clientSession.getUserSession();
        var user = userSession.getUser();
        ManagedIssuerPolicy.requireManagedClient(realm, client);
        if (!realm.getId().equals(clientSession.getRealm().getId())
                || !realm.getId().equals(userSession.getRealm().getId())
                || user == null || !user.isEnabled() || user.getServiceAccountClientLink() != null
                || userSession.isOffline() || userSession.getState() != UserSessionModel.State.LOGGED_IN
                || !"openid-connect".equals(clientSession.getProtocol())
                || session.getContext().getClient() == null
                || !client.getId().equals(session.getContext().getClient().getId())
                || !AuthenticationManager.isSessionValid(realm, userSession)
                || !AuthenticationManager.isClientSessionValid(realm, client, userSession, clientSession)) {
            throw new IllegalStateException("Current human client session required");
        }
        String encoded = clientSession.getNote(CONTEXT);
        if (encoded == null || encoded.length() > 8192) throw new IllegalStateException("Managed issuer evidence required");
        Admission admission = FlowBridge.JSON.readValue(encoded, Admission.class);
        if (admission == null || admission.selection() == null
                || !realm.getId().equals(admission.realm_id())
                || !client.getId().equals(admission.client_uuid())
                || !user.getId().equals(admission.subject())
                || !client.getClientId().equals(admission.selection().client_id())
                || !client.getAttribute("marty.organization_id").equals(admission.selection().organization_id())
                || !client.getAttribute("marty.application_id").equals(admission.selection().application_id())
                || verifiedBinding == null
                || !verifiedBinding.equals(refresh ? admission.instance_id() : admission.selection().nonce())) {
            throw new IllegalStateException("Managed issuer evidence changed");
        }
        ManagedIssuerPolicy.canonicalUuid(admission.instance_id());
        ManagedIssuerPolicy.bounded(admission.selection().authentication_session_id(), 16, 256);
        ManagedIssuerPolicy.bounded(admission.selection().nonce(), 16, 512);
        ManagedIssuerPolicy.bounded(admission.subject(), 1, 255);
        if (admission.subject().startsWith("api_key:")) throw new IllegalStateException("Human subject required");
        String method = ManagedFlowAuthenticator.requireMethod(admission.authentication_method());
        if (ManagedFlowAuthenticator.OPEN_BADGE.equals(method)) {
            ManagedIssuerPolicy.canonicalUuid(admission.credential_instance_id());
            if (!"".equals(admission.provider()) || !"".equals(admission.provider_config())) {
                throw new IllegalStateException("Wallet and broker evidence are exclusive");
            }
        } else if (admission.credential_instance_id() != null) {
            throw new IllegalStateException("Native authentication cannot adopt wallet evidence");
        }
        ManagedFlowAuthenticator.revalidateProvider(session, realm, admission.provider(),
                admission.selection().organization_id(), admission.provider_config());
        return admission;
    }

    static FlowBridge.IssuerAuthorizeRequest request(Admission admission,
            AuthenticatedClientSessionModel clientSession) {
        var selection = admission.selection();
        return new FlowBridge.IssuerAuthorizeRequest(admission.instance_id(), selection.organization_id(),
                selection.application_id(), selection.client_id(), selection.authentication_session_id(),
                admission.subject(), ManagedIssuerPolicy.bounded(clientSession.getId(), 1, 255),
                ManagedIssuerPolicy.bounded(clientSession.getUserSession().getId(), 1, 255));
    }

    record Admission(String instance_id, FlowBridge.StartRequest selection, String subject,
                     String realm_id, String client_uuid, String provider, String provider_config,
                     String authentication_method, String credential_instance_id) { }
}
