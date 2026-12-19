package dev.marty.keycloak.flow;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

public abstract class ManagedFlowAuthenticatorFactory implements AuthenticatorFactory {
    private final boolean completion;
    ManagedFlowAuthenticatorFactory(boolean completion) { this.completion = completion; }
    public String getId() { return completion ? "marty-flow-completion" : "marty-flow-admission"; }
    public String getDisplayType() { return completion ? "Complete organization Flow" : "Admit organization Flow"; }
    public String getHelpText() { return "Required organization/application Flow binding for human OIDC authentication."; }
    public String getReferenceCategory() { return "organization-flow"; }
    public boolean isConfigurable() { return false; }
    public boolean isUserSetupAllowed() { return false; }
    public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[] { AuthenticationExecutionModel.Requirement.REQUIRED };
    }
    public Authenticator create(KeycloakSession session) { return new ManagedFlowAuthenticator(completion); }
    public void init(Config.Scope config) { }
    public void postInit(KeycloakSessionFactory factory) { }
    public void close() { }
    public static final class Admission extends ManagedFlowAuthenticatorFactory {
        public Admission() { super(false); }
    }
    public static final class Completion extends ManagedFlowAuthenticatorFactory {
        public Completion() { super(true); }
    }
}
