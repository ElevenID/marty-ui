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
    private ManagedFlowAuthenticator.FlowClient client;
    public ManagedFlowRequiredAction() { }
    ManagedFlowRequiredAction(ManagedFlowAuthenticator.FlowClient client) { this.client = client; }
    public void evaluateTriggers(RequiredActionContext context) {
        context.getAuthenticationSession().addRequiredAction(ID);
    }
    public void requiredActionChallenge(RequiredActionContext context) {
        try {
            ManagedIssuerPolicy.requireInstalled(context.getSession(), context.getRealm());
            if (ManagedFlowAuthenticator.isCompleted(context.getRealm(),
                    context.getAuthenticationSession(), context.getUser())) {
                var auth = context.getAuthenticationSession();
                ManagedFlowAuthenticator.revalidateProvider(context.getSession(), context.getRealm(), auth);
                if (client == null) client = FlowBridge.fromEnvironment();
                var selection = ManagedFlowAuthenticator.selection(context.getRealm(), auth);
                String instance = auth.getAuthNote(ManagedFlowAuthenticator.INSTANCE);
                var result = client.complete(new FlowBridge.CompleteRequest(
                        instance, selection.authentication_session_id(), context.getUser().getId()));
                if (!instance.equals(result.instance_id())) throw new IllegalStateException("Flow mismatch");
                ManagedIssuerSession.promote(context.getSession(), context.getRealm(), auth, context.getUser());
                context.success();
                return;
            }
        } catch (Exception error) {
            // A shortcut or a changed client/session cannot manufacture completion.
        }
        context.failure();
    }
    public void processAction(RequiredActionContext context) { context.failure(); }
    public RequiredActionProvider create(KeycloakSession session) { return this; }
    public String getId() { return ID; }
    public String getDisplayText() { return "Require completed organization Flow"; }
    public void init(Config.Scope config) { }
    public void postInit(KeycloakSessionFactory factory) { }
    public void close() { }
}
