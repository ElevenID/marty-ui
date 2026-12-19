"""Create the disposable Auth startup binding through its existing owners.

Only the enclosing owned Compose fixture calls this helper. Organization first
identifies and explicitly links its normally seeded administrator. Flow then
authorizes that real membership and creates, validates/activates and binds its
canonical authentication definition through its ordinary management API.

No database rows, installer grants or signed-bootstrap receipts are fabricated.
The local Organization operator command is a fixture setup operation; these
receipts do not qualify the protected installer or an installed login journey.
Mutations are deliberately not retried after an ambiguous transport failure.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID, uuid4


APPLICATION = "oidc-login"
MAX_RESPONSE = 1024 * 1024
OrganizationCommand = Callable[[str, bytes], bytes]
FlowRequest = Callable[[str, str, dict | None, dict[str, str]], bytes]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _uuid(value: object) -> str:
    try:
        parsed = UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise RuntimeError("Owner response did not contain a canonical UUID") from None
    _require(parsed.int != 0 and str(parsed) == value,
             "Owner response did not contain a canonical UUID")
    return str(parsed)


def _json(raw: bytes) -> dict:
    _require(len(raw) <= MAX_RESPONSE, "Owner response exceeded its limit")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        raise RuntimeError("Owner response was not JSON") from None
    _require(isinstance(value, dict), "Owner response was not an object")
    return value


def _encoded(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _stored_time(value: object) -> datetime:
    # The write response can have nanoseconds; PostgreSQL retains microseconds.
    # Compare that defined storage precision without ignoring the timestamp.
    _require(isinstance(value, str) and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z", value) is not None,
        "Flow binding timestamp is invalid")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise RuntimeError("Flow binding timestamp is invalid") from None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("The owned Flow endpoint attempted a redirect")


def bootstrap_owner(
    *, organization_id: str, issuer: str, provider_subject: str,
    provider_id: str, provider_revision: int, client_id: str,
    service_token: str,
    organization_command: OrganizationCommand, evidence_dir: Path,
    flow_base_url: str | None = None, flow_request: FlowRequest | None = None,
) -> dict:
    """Return evidence after an exact, freshly owned binding reads back active.

    ``organization_command`` executes the given existing subcommand with JSON on
    stdin in the fixture's inspected Organization container, as its normal UID,
    after loading its existing secret-file environment. The caller owns container
    identification, lifetime, logs and cleanup. It must never attach this helper
    to a pre-existing service or reuse an installation database.

    Supply either an explicit HTTP loopback port or ``flow_request`` executing a
    fixed HTTP transport inside the inspected owned Flow container. The callback
    accepts only the relative path, must disable proxies/redirects, bound time and
    response size, and require HTTP 200 before returning response bytes. Its
    service token and tenant/principal headers exercise the management handlers
    used behind Gateway; permission decisions come from Organization. This does
    not claim to authenticate a browser session or to test Gateway.
    """
    _uuid(organization_id)
    if flow_request is not None:
        _require(callable(flow_request) and flow_base_url is None,
                 "Use exactly one owned Flow transport")
    else:
        _require(isinstance(flow_base_url, str), "An owned Flow transport is required")
        endpoint = urlsplit(flow_base_url)
        _require(endpoint.scheme == "http" and endpoint.hostname == "127.0.0.1"
                 and endpoint.port is not None and endpoint.path in {"", "/"}
                 and endpoint.username is None and endpoint.password is None
                 and not endpoint.query and not endpoint.fragment,
                 "Flow owner setup requires its owned HTTP loopback port")
    issuer_url = urlsplit(issuer)
    _require(issuer_url.scheme == "https" and issuer_url.hostname is not None
             and issuer_url.username is None and issuer_url.password is None
             and not issuer_url.query and not issuer_url.fragment,
             "Fixture identity linking requires the exact trusted HTTPS issuer")
    _require(1 <= len(provider_subject) <= 255
             and all(33 <= ord(c) <= 126 for c in provider_subject),
             "Fixture provider subject is invalid")
    _require(isinstance(provider_revision, int) and not isinstance(provider_revision, bool)
             and provider_revision > 0 and bool(provider_id) and bool(client_id),
             "Fixture registration selection is invalid")
    _require(32 <= len(service_token) <= 4096
             and all(33 <= ord(c) <= 126 for c in service_token),
             "Fixture owner service token is invalid")
    evidence_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    _require(stat.S_ISDIR(evidence_dir.lstat().st_mode), "Owner evidence is not a directory")

    def retain(name: str, value: dict) -> None:
        # Fresh files prevent an interrupted run from silently overwriting evidence.
        descriptor = os.open(evidence_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(_encoded(value))

    principal_id = str(uuid4())
    _require(principal_id != provider_subject, "Fixture subject must not be its canonical principal")
    scope = {
        "schema": "elevenid.packaged-auth-owner/v1",
        "organization_id": organization_id,
        "principal_id": principal_id,
        "application_id": APPLICATION,
        "signed_bootstrap_qualified": False,
        "installed_journey_qualified": False,
        "installation_ready": False,
        "automatic_replay_allowed": False,
    }
    retain("owner-started.json", scope)
    inspection_request = {
        "schema": "elevenid.installer-managed-auth-organization-inspect/v1",
        # These UUIDs correlate the existing read-only inspection request only.
        # They do not represent an installed system or a signed authorization.
        "installation_id": str(uuid4()),
        "request_id": str(uuid4()),
        "organization_id": organization_id,
    }
    inspection = _json(organization_command("oidc-bootstrap-inspect", _encoded(inspection_request)))
    _require(inspection.get("schema") == "elevenid.installer-managed-auth-organization-inspection/v1"
             and all(inspection.get(key) == inspection_request[key]
                     for key in ("installation_id", "request_id", "organization_id"))
             and inspection.get("automatic_replay_allowed") is False,
             "Organization inspection did not match the owned fixture")
    member_id = _uuid(inspection.get("member_id"))
    retain("organization-inspected.json", inspection)
    identity_link = {
        "action": "bootstrap_admin", "organization_id": organization_id,
        "member_id": member_id, "principal_id": principal_id,
        "issuer": issuer, "subject": provider_subject,
    }
    # Keep the exact intent even if the local command exits ambiguously.
    retain("organization-link-request.json", identity_link)
    confirmation = organization_command("oidc-identity-link", _encoded(identity_link))
    _require(confirmation.strip() == b"OIDC identity link operation confirmed",
             "Organization did not confirm its exact fixture identity link")
    retain("organization-linked.json", {**scope, "member_id": member_id, "linked": True})

    opener = build_opener(ProxyHandler({}), _NoRedirect())

    def request(method: str, path: str, value: dict | None = None) -> dict:
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "X-Service-Token": service_token, "X-User-ID": principal_id,
                   "X-Organization-ID": organization_id}
        if flow_request is not None:
            return _json(flow_request(method, path, value, headers))
        req = Request(flow_base_url.rstrip("/") + path,
                      data=None if value is None else _encoded(value), method=method,
                      headers=headers)
        try:
            with opener.open(req, timeout=20) as response:
                _require(response.status == 200, "Flow owner returned an unexpected status")
                return _json(response.read(MAX_RESPONSE + 1))
        except HTTPError as error:
            # Error bodies and request diagnostics may contain internal context.
            raise RuntimeError(f"Flow owner {method} failed (HTTP {error.code})") from None
        except (URLError, OSError):
            raise RuntimeError(f"Flow owner {method} transport failed; do not replay mutations") from None

    binding_path = f"/v1/flows/application-bindings/{APPLICATION}"
    query = "?" + urlencode({"organization_id": organization_id})
    catalog = request("GET", binding_path + "/oidc-providers" + query)
    _require(catalog.get("schema_version") == 1 and catalog.get("registry_configured") is True
             and catalog.get("organization_id") == organization_id
             and catalog.get("application_id") == APPLICATION
             and isinstance(catalog.get("providers"), list),
             "Flow did not return its scoped provider registry")
    selected = [entry for entry in catalog["providers"] if isinstance(entry, dict)
                and isinstance(entry.get("provider_registration"), dict)
                and entry["provider_registration"].get("id") == provider_id
                and entry["provider_registration"].get("revision") == provider_revision]
    _require(len(selected) == 1, "Flow registry selection was absent or ambiguous")
    provider = selected[0]
    reference = provider["provider_registration"]
    _require(provider.get("adapter") == "keycloak" and provider.get("issuer") == issuer
             and provider.get("client_id") == client_id and provider.get("external_issuer") is None
             and set(reference) == {"id", "revision", "configuration_digest"}
             and isinstance(reference.get("configuration_digest"), str)
             and re.fullmatch(r"sha256:[a-f0-9]{64}", reference["configuration_digest"]) is not None,
             "Flow registry does not match the exact fixture Keycloak registration")
    retain("provider-selected.json", provider)

    definition = request("POST", "/v1/flows/definitions", {
        "organization_id": organization_id, "name": "Packaged Auth startup",
        "flow_type": "custom", "approval_strategy": "AUTO",
        "extension": {
            "extension_uri": "urn:marty:flow:oidc-authentication:v1", "extension_version": "1",
            "extends_flow_type": "custom", "entry_step_id": "authenticate",
            "steps": [{"step_id": "authenticate", "action": "oidc_authenticate"},
                      {"step_id": "verify_membership", "action": "verify_existing_membership"}],
            "transitions": [{"from_step_id": "authenticate", "to_step_id": "verify_membership",
                             "outcome": "SUCCESS"}],
        },
    })
    definition_id = _uuid(definition.get("id"))
    _require(definition.get("organization_id") == organization_id
             and definition.get("version") == 1 and definition.get("status") == "DRAFT",
             "Flow did not create the expected fresh definition")
    retain("definition-created.json", definition)
    activated = request("POST", f"/v1/flows/definitions/{definition_id}/activate")
    _require(activated.get("id") == definition_id and activated.get("organization_id") == organization_id
             and activated.get("version") == 1 and activated.get("status") == "ACTIVE",
             "Flow did not activate the exact definition")
    retain("definition-activated.json", activated)
    binding = request("PUT", binding_path, {
        "organization_id": organization_id, "flow_definition_id": definition_id,
        "flow_definition_version": 1, "issuer_did": "",
        "oidc": {"client_id": client_id, "identity_provider": None, "external_issuer": None,
                 "provider_registration": reference},
        "account_policy": "existing_principal_subject", "enabled": True, "expected_revision": 0,
    })
    _require(binding.get("organization_id") == organization_id
             and binding.get("application_id") == APPLICATION
             and binding.get("definition") == {"organization_id": organization_id,
                                               "definition_id": definition_id, "version": 1}
             and binding.get("enabled") is True and binding.get("revision") == 1
             and binding.get("account_policy") == "existing_principal_subject"
             and isinstance(binding.get("oidc"), dict)
             and binding["oidc"].get("provider_registration") == reference
             and binding["oidc"].get("client_id") == client_id
             and isinstance(binding.get("policy_configuration_digest"), str)
             and re.fullmatch(r"sha256:[a-f0-9]{64}", binding["policy_configuration_digest"]) is not None,
             "Flow did not apply the exact owner-approved binding")
    retain("binding-applied.json", binding)
    observed = request("GET", binding_path + query)
    _require({key: value for key, value in observed.items() if key != "updated_at"}
             == {key: value for key, value in binding.items() if key != "updated_at"}
             and _stored_time(observed.get("updated_at")) == _stored_time(binding.get("updated_at")),
             "Flow binding readback changed after owner approval")
    retain("binding-readback.json", observed)
    result = {
        **scope, "member_id": member_id, "flow_definition_id": definition_id,
        "flow_definition_version": 1, "binding_revision": 1,
        "provider_registration": reference,
        "configuration_digest": binding["policy_configuration_digest"],
        "binding_enabled": True, "owner_binding_read_back": True,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }
    retain("owner-bootstrap.json", result)
    return result
