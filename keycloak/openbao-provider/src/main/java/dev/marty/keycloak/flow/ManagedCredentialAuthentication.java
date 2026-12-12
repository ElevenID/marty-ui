package dev.marty.keycloak.flow;

import java.net.URI;
import java.time.Instant;
import java.util.Set;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.QRCodeUtils;

/** A wallet challenge in Keycloak's own authentication-session/form lifecycle. */
final class ManagedCredentialAuthentication {
    static final String CHILD = "marty.flow.credential.instance";
    static final String CONSUMED = "marty.flow.credential.consumed";
    static final String SUBJECT = "marty.flow.credential.subject";
    static final String EXPIRES = "marty.flow.credential.expires";
    private static final String ACTION = "marty_credential_action";
    private static final Set<String> STATUSES = Set.of("pending", "ready", "consumed", "rejected", "cancelled", "expired");

    private ManagedCredentialAuthentication() { }

    static void clear(AuthenticationSessionModel auth) {
        for (String note : new String[] {CHILD, CONSUMED, SUBJECT, EXPIRES}) auth.removeAuthNote(note);
    }

    static void authenticate(AuthenticationFlowContext context, ManagedFlowAuthenticator.FlowClient client)
            throws Exception {
        requireContext(context);
        context.clearUser();
        // This method proves a fresh wallet presentation; it never inherits an
        // upstream broker timestamp or pretends to be Cookie authentication.
        // Keycloak supplies AUTH_TIME when the normal required actions finish.
        var auth = context.getAuthenticationSession();
        auth.removeAuthNote(AuthenticationManager.SSO_AUTH);
        auth.removeClientNote(AuthenticationManager.AUTH_TIME_BROKER);
        var request = request(context);
        var progress = auth.getAuthNote(CHILD) == null
                ? client.startCredential(request) : client.readCredential(request);
        validate(context, request, progress, false);
        challenge(context, progress);
    }

    static void action(AuthenticationFlowContext context, ManagedFlowAuthenticator.FlowClient client)
            throws Exception {
        requireContext(context);
        var fields = context.getHttpRequest().getDecodedFormParameters();
        var actions = fields.get(ACTION);
        if (fields.size() != 1 || actions == null || actions.size() != 1) {
            throw new IllegalStateException("An explicit wallet action is required");
        }
        var request = request(context);
        if ("cancel".equals(actions.get(0))) {
            // Abandon the Keycloak continuation even if its owner is unavailable.
            // No successful issuer result can use the cleared local evidence;
            // the inaccessible child then retains its original deadline.
            try { client.cancelCredential(request); } catch (Exception ignored) { }
            clear(context.getAuthenticationSession());
            ManagedFlowAuthenticator.clearAdmission(context.getAuthenticationSession());
            context.clearUser();
            context.cancelLogin();
            return;
        }
        if (!"continue".equals(actions.get(0))) throw new IllegalStateException("Unsupported wallet action");
        context.clearUser();
        var progress = client.readCredential(request);
        validate(context, request, progress, false);
        if ("pending".equals(progress.status())) {
            challenge(context, progress);
            return;
        }
        // Only this explicit native form POST may consume a ready result. An
        // uncertain reply is recovered through the owner's exact-context retry.
        var consumed = client.consumeCredential(request);
        validate(context, request, consumed, true);
        if (!"consumed".equals(consumed.status())) throw new IllegalStateException("Wallet proof is unavailable");
        String subject = ManagedIssuerPolicy.bounded(consumed.subject(), 1, 255);
        if (subject.startsWith("api_key:")) throw new IllegalStateException("Existing human member required");
        UserModel user = context.getSession().users().getUserById(context.getRealm(), subject);
        if (user == null || !user.isEnabled() || !subject.equals(user.getId())
                || user.getServiceAccountClientLink() != null) {
            throw new IllegalStateException("Existing human identity required");
        }
        var auth = context.getAuthenticationSession();
        auth.setAuthNote(SUBJECT, subject);
        auth.setAuthNote(CONSUMED, consumed.credential_instance_id());
        context.setUser(user);
        requireConsumed(context.getRealm(), auth, user);
        context.success();
    }

    static void requireConsumed(RealmModel realm, AuthenticationSessionModel auth, UserModel user)
            throws Exception {
        ManagedFlowAuthenticator.requireAdmitted(realm, auth);
        if (!ManagedFlowAuthenticator.OPEN_BADGE.equals(ManagedFlowAuthenticator.authenticationMethod(auth))
                || user == null || !user.isEnabled() || user.getServiceAccountClientLink() != null
                || !user.getId().equals(auth.getAuthNote(SUBJECT))
                || !ManagedIssuerPolicy.canonicalUuid(auth.getAuthNote(CHILD)).equals(auth.getAuthNote(CONSUMED))
                || !Instant.parse(auth.getAuthNote(EXPIRES)).isAfter(Instant.now())) {
            throw new IllegalStateException("Current consumed wallet proof required");
        }
    }

    private static void requireContext(AuthenticationFlowContext context) throws Exception {
        ManagedIssuerPolicy.requireInstalled(context.getSession(), context.getRealm());
        ManagedIssuerPolicy.requireManagedClient(context.getRealm(), context.getAuthenticationSession().getClient());
        ManagedFlowAuthenticator.requireAdmitted(context.getRealm(), context.getAuthenticationSession());
        if (!ManagedFlowAuthenticator.OPEN_BADGE.equals(ManagedFlowAuthenticator.authenticationMethod(context.getAuthenticationSession()))
                || !"".equals(context.getAuthenticationSession().getAuthNote(ManagedFlowAuthenticator.PROVIDER))
                || ManagedFlowAuthenticator.hasProviderHint(context)) {
            throw new IllegalStateException("Managed wallet method required");
        }
    }

    private static FlowBridge.CredentialRequest request(AuthenticationFlowContext context) {
        var auth = context.getAuthenticationSession();
        var selection = ManagedFlowAuthenticator.selection(context.getRealm(), auth);
        return new FlowBridge.CredentialRequest(auth.getAuthNote(ManagedFlowAuthenticator.INSTANCE),
                selection.authentication_session_id());
    }

    private static void validate(AuthenticationFlowContext context, FlowBridge.CredentialRequest request,
            FlowBridge.CredentialResponse progress, boolean consuming) throws Exception {
        requireContext(context);
        if (progress == null || !request.instance_id().equals(progress.instance_id())
                || !STATUSES.contains(progress.status())
                || Set.of("rejected", "cancelled", "expired").contains(progress.status())
                || (consuming && (!"consumed".equals(progress.status()) || progress.subject() == null))
                || (!consuming && progress.subject() != null)) {
            throw new IllegalStateException("Wallet authentication is unavailable");
        }
        String child = ManagedIssuerPolicy.canonicalUuid(progress.credential_instance_id());
        var auth = context.getAuthenticationSession();
        String admittedChild = auth.getAuthNote(CHILD);
        Instant expires = Instant.parse(progress.expires_at());
        String admittedExpiry = auth.getAuthNote(EXPIRES);
        if ((admittedChild != null && !admittedChild.equals(child))
                || !expires.isAfter(Instant.now())
                || (admittedExpiry != null && expires.isAfter(Instant.parse(admittedExpiry)))) {
            throw new IllegalStateException("Wallet authentication changed or expired");
        }
        if (progress.authorization_url() != null) authorizationUri(progress.authorization_url());
        if ("pending".equals(progress.status()) && progress.authorization_url() == null) {
            throw new IllegalStateException("Wallet challenge is unavailable");
        }
        if ("consumed".equals(progress.status()) && progress.authorization_url() != null) {
            throw new IllegalStateException("Consumed wallet challenge changed");
        }
        auth.setAuthNote(CHILD, child);
        auth.setAuthNote(EXPIRES, expires.toString());
    }

    private static String authorizationUri(String value) {
        if (value.length() > 8192 || value.isBlank()) throw new IllegalStateException("Invalid wallet transport");
        URI uri = URI.create(value);
        if (!"openid4vp".equals(uri.getScheme()) || !"authorize".equals(uri.getHost())
                || uri.getPort() != -1 || uri.getRawUserInfo() != null || uri.getRawFragment() != null
                || !(uri.getRawPath() == null || uri.getRawPath().isEmpty())
                || uri.getRawQuery() == null || uri.getRawQuery().isEmpty()) {
            throw new IllegalStateException("Invalid wallet transport");
        }
        return value;
    }

    private static void challenge(AuthenticationFlowContext context, FlowBridge.CredentialResponse progress)
            throws Exception {
        String authorization = progress.authorization_url() == null ? null : authorizationUri(progress.authorization_url());
        var form = context.form().setAttribute("martyBadgeReady", !"pending".equals(progress.status()))
                .setAttribute("martyBadgeAuthorizationUri", authorization)
                .setAttribute("martyBadgeQr", authorization == null ? null : QRCodeUtils.encodeAsQRString(authorization, 256, 256))
                .setAttribute("martyBadgeExpiresAt", Instant.parse(progress.expires_at()).toString());
        var response = form.createForm("marty-open-badge.ftl");
        response.getHeaders().putSingle("Cache-Control", "no-store");
        response.getHeaders().putSingle("Referrer-Policy", "no-referrer");
        context.challenge(response);
    }
}
