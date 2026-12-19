package dev.marty.keycloak.kms;

import org.keycloak.Config;
import org.keycloak.crypto.InternalTokenEncryptionProvider;
import org.keycloak.crypto.InternalTokenEncryptionProviderFactory;
import org.keycloak.jose.jwe.JWEException;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/** Adapts Keycloak's internal encryption SPI to the realm-scoped OpenBao transport. */
public final class RemoteInternalTokenEncryptionProviderFactory implements InternalTokenEncryptionProviderFactory {
    @Override
    public InternalTokenEncryptionProvider create(KeycloakSession session) {
        return new InternalTokenEncryptionProvider() {
            @Override
            public String encrypt(Purpose purpose, byte[] signedPayload) throws JWEException {
                try {
                    return RemoteDirectJwe.encode(session, remotePurpose(purpose), signedPayload);
                } catch (RuntimeException error) {
                    throw new JWEException(error);
                }
            }

            @Override
            public byte[] decrypt(Purpose purpose, String encryptedToken) throws JWEException {
                try {
                    return RemoteDirectJwe.decode(session, remotePurpose(purpose), encryptedToken);
                } catch (RuntimeException error) {
                    throw new JWEException(error);
                }
            }

            @Override
            public void close() {}
        };
    }

    private static String remotePurpose(InternalTokenEncryptionProvider.Purpose purpose) {
        return switch (purpose) {
            case RESTART_COOKIE -> "cookie";
            case CIBA_AUTHENTICATION_REQUEST -> "ciba";
        };
    }

    @Override
    public String getId() {
        return "openbao";
    }

    @Override
    public void init(Config.Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {}

    @Override
    public void close() {}
}
