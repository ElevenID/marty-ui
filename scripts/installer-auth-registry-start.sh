#!/bin/sh
# Fixed Auth-only projection; the signed installer binds every source byte.
# The container keeps its ordinary image UID and normal service entrypoint.
set -eu
umask 077
[ "$(id -u)" = 10001 ]
[ "${SERVICE_NAME:-}" = auth ]
[ "${OIDC_PROVIDER_MODE:-}" = registry ]
[ "${OIDC_PROVIDER_REGISTRY_FILE:-}" = /etc/marty/oidc-provider-registry.json ]
[ "${OIDC_PROVIDER_CREDENTIALS_FILE:-}" = /run/marty-oidc-private/credentials.json ]
[ -d /run/marty-oidc-private ]
[ ! -L /run/marty-oidc-private ]
[ "$(stat -c '%u:%a' /run/marty-oidc-private)" = 10001:700 ]
for name in credentials.json native-publishable-key client-secret; do
    [ ! -L "/run/marty-oidc-private/$name" ]
done
install -m 0400 /etc/marty/oidc-provider-credentials.json /run/marty-oidc-private/credentials.json
install -m 0400 /etc/marty/oidc-native-publishable-key /run/marty-oidc-private/native-publishable-key
if [ -s /run/secrets/external_oidc_client_secret ]; then
    install -m 0400 /run/secrets/external_oidc_client_secret /run/marty-oidc-private/client-secret
else
    [ ! -e /run/marty-oidc-private/client-secret ]
fi
exec /app/services/entrypoint.sh
