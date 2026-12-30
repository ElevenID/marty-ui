package dev.marty.keycloak.flow;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationFlowException;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;

/** Select the native browser only from the already admitted owner method. */
public final class ManagedNativeMethodCondition implements ConditionalAuthenticator, AuthenticatorFactory {
    static final String ID = "marty-flow-native-method";

    public boolean matchCondition(AuthenticationFlowContext context) {
        try {
            ManagedIssuerPolicy.requireInstalled(context.getSession(), context.getRealm());
            ManagedIssuerPolicy.requireManagedClient(context.getRealm(), context.getAuthenticationSession().getClient());
            ManagedFlowAuthenticator.requireAdmitted(context.getRealm(), context.getAuthenticationSession());
            if (ManagedFlowAuthenticator.OPEN_BADGE.equals(
                    ManagedFlowAuthenticator.authenticationMethod(context.getAuthenticationSession()))) {
                ManagedCredentialAuthentication.requireConsumed(context.getRealm(), context.getAuthenticationSession(), context.getUser());
                return false;
            }
            return true;
        } catch (Exception error) {
            // A failed condition is an aborted flow, never a skipped password
            // branch or a fallback from an unavailable credential method.
            throw new AuthenticationFlowException(AuthenticationFlowError.ACCESS_DENIED);
        }
    }

    public void action(AuthenticationFlowContext context) { context.failure(AuthenticationFlowError.ACCESS_DENIED); }
    public boolean requiresUser() { return false; }
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) { }
    public Authenticator create(KeycloakSession session) { return this; }
    public String getId() { return ID; }
    public String getDisplayType() { return "Use the admitted native authentication method"; }
    public String getHelpText() { return "Run the existing Keycloak browser only when the approved Flow selected native credentials or an OIDC broker."; }
    public String getReferenceCategory() { return "organization-flow"; }
    public boolean isConfigurable() { return false; }
    public boolean isUserSetupAllowed() { return false; }
    public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[] {AuthenticationExecutionModel.Requirement.REQUIRED};
    }
    public void init(Config.Scope config) { }
    public void postInit(KeycloakSessionFactory factory) { }
    public void close() { }
}
