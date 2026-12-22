package dev.marty.keycloak.flow;

import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/** Last issuance gate, including password-reset and action-token continuations. */
public final class ManagedFlowRequiredAction implements RequiredActionProvider, RequiredActionFactory {
    static final String ID = "marty-flow-required";
    private static final String REQUEST_COMPLETION = "marty.flow.required-action.completed";
    private ManagedFlowAuthenticator.FlowClient client;
    public ManagedFlowRequiredAction() { }
    ManagedFlowRequiredAction(ManagedFlowAuthenticator.FlowClient client) { this.client = client; }
    public void evaluateTriggers(RequiredActionContext context) {
        // Keycloak evaluates the triggers again after a successful action in
        // the same request. Each new Keycloak request must revalidate the owner.
        if (context.getSession().getAttribute(REQUEST_COMPLETION) instanceof VerifiedAction verified) {
            try {
                if (verified.equals(completedAction(context))) return;
            } catch (Exception error) {
                // A changed admission still requires the managed action.
            }
        }
        context.getAuthenticationSession().addRequiredAction(ID);
    }

    public void requiredActionChallenge(RequiredActionContext context) {
        try {
            ManagedIssuerPolicy.requireInstalled(context.getSession(), context.getRealm());
            var verified = completedAction(context);
            var auth = context.getAuthenticationSession();
            ManagedFlowAuthenticator.revalidateProvider(context.getSession(), context.getRealm(), auth);
            if (client == null) client = FlowBridge.fromEnvironment();
            var result = client.complete(new FlowBridge.CompleteRequest(
                    verified.instance(), verified.selection().authentication_session_id(), verified.subject()));
            if (!verified.instance().equals(result.instance_id())) throw new IllegalStateException("Flow mismatch");
            ManagedIssuerSession.promote(context.getSession(), context.getRealm(), auth, context.getUser());
            context.success();
            context.getSession().setAttribute(REQUEST_COMPLETION, verified);
            return;
        } catch (Exception error) {
            context.getSession().removeAttribute(REQUEST_COMPLETION);
            context.failure();
        }
    }

    private static VerifiedAction completedAction(RequiredActionContext context) throws Exception {
        var auth = context.getAuthenticationSession();
        var realm = context.getRealm();
        var user = context.getUser();
        if (!ManagedFlowAuthenticator.isCompleted(realm, auth, user)) {
            throw new IllegalStateException("Completed managed authentication required");
        }
        return new VerifiedAction(auth.getAuthNote(ManagedFlowAuthenticator.INSTANCE), user.getId(),
                ManagedFlowAuthenticator.selection(realm, auth));
    }

    private record VerifiedAction(String instance, String subject, FlowBridge.StartRequest selection) { }

    public void processAction(RequiredActionContext context) { context.failure(); }
    public RequiredActionProvider create(KeycloakSession session) { return this; }
    public String getId() { return ID; }
    public String getDisplayText() { return "Require completed organization Flow"; }
    public void init(Config.Scope config) { }
    public void postInit(KeycloakSessionFactory factory) { }
    public void close() { }
}
