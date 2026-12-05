from __future__ import annotations

from scripts.operator_gateway import (
    GatewayActorConfigurationError,
    resolve_gateway_actor,
)


def test_shared_gateway_actor_rejects_service_credential_only_configuration() -> None:
    environment = {
        "ISSUANCE_API_KEY": "private-service-key",
        "ISSUANCE_API_BASE_URL": "http://legacy-issuance:8005",
    }
    try:
        resolve_gateway_actor(environment, required_scopes=("credentials:issue",))
    except GatewayActorConfigurationError as error:
        rendered = str(error)
    else:
        raise AssertionError("service credential must not authenticate a gateway actor")

    assert "MARTY_API_KEY is required" in rendered
    assert "private-service-key" not in rendered
    assert "legacy-issuance" not in rendered
