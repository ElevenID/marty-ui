package dev.marty.keycloak.flow;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory;

public final class ManagedIssuerExecutorFactory implements ClientPolicyExecutorProviderFactory {
    public ClientPolicyExecutorProvider create(KeycloakSession session) { return new ManagedIssuerExecutor(session); }
    public String getId() { return ManagedIssuerPolicy.EXECUTOR; }
    public String getHelpText() { return "Require the current organization Flow grant before human OIDC issuance and refresh."; }
    public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    public void init(Config.Scope config) { }
    public void postInit(KeycloakSessionFactory factory) { }
    public void close() { }
}
