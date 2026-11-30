"""Managed credential login has one trusted organization/application selection."""

from pathlib import Path
import runpy
import urllib.request

import pytest


ROOT = Path(__file__).resolve().parents[1]
CHECK = runpy.run_path(str(ROOT / "scripts/check-selfhost-production.py"))
validate = CHECK["validate_credential_login_config"]
CheckError = CHECK["CheckError"]
ORGANIZATION = "750e8400-e29b-41d4-a716-446655440001"
OTHER_ORGANIZATION = "750e8400-e29b-41d4-a716-446655440002"
REMOVED_SETTINGS = (
    "CREDENTIAL_LOGIN_MODE",
    "CREDENTIAL_LOGIN_POLICY_ID",
    "CREDENTIAL_LOGIN_TRUST_PROFILE_ID",
    "CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID",
    "CREDENTIAL_LOGIN_ISSUER_DID",
    "CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER",
    "CREDENTIAL_LOGIN_CREATE_USERS",
)


def test_checker_import_does_not_read_seeded_environment_defaults(monkeypatch):
    original = Path.read_text

    def read_without_example(path, *args, **kwargs):
        if path == ROOT / ".env.selfhost.production.example":
            pytest.fail("Preflight import must not depend on a seeded login policy")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_without_example)
    loaded = runpy.run_path(str(ROOT / "scripts/check-selfhost-production.py"))
    assert loaded["validate_credential_login_config"]({"MARTY_ORG_ID": ORGANIZATION}) == (
        f"organization_id={ORGANIZATION} application_id=credential-login"
    )


@pytest.mark.parametrize("values", [
    {"MARTY_ORG_ID": ORGANIZATION},
    {"CREDENTIAL_LOGIN_ORGANIZATION_ID": ORGANIZATION},
    {"CREDENTIAL_LOGIN_ORGANIZATION_ID": f" {ORGANIZATION}\t", "MARTY_ORG_ID": OTHER_ORGANIZATION},
])
def test_requires_trusted_organization_and_defaults_only_the_application(values):
    assert validate(values) == f"organization_id={ORGANIZATION} application_id=credential-login"


@pytest.mark.parametrize("values", [
    {},
    {"MARTY_ORG_ID": ""},
    {"MARTY_ORG_ID": "  "},
    {"CREDENTIAL_LOGIN_ORGANIZATION_ID": "", "MARTY_ORG_ID": ORGANIZATION},
    {"CREDENTIAL_LOGIN_ORGANIZATION_ID": " \t", "MARTY_ORG_ID": ORGANIZATION},
])
def test_missing_or_explicitly_blank_organization_cannot_select_a_fallback(values):
    with pytest.raises(CheckError, match="ORGANIZATION_ID or MARTY_ORG_ID is required"):
        validate(values)


@pytest.mark.parametrize("application", ["0", "customer-login", "member.sign_in-2", "a" * 64])
def test_accepts_explicit_bounded_application_identifiers(application):
    assert validate({"MARTY_ORG_ID": ORGANIZATION, "CREDENTIAL_LOGIN_APPLICATION_ID": application}) == (
        f"organization_id={ORGANIZATION} application_id={application}"
    )


@pytest.mark.parametrize("application", [
    "", " ", " login", "login ", "Login", "-login", "_login", ".login",
    "flow/login", "flow?purpose=login", "log\u0131n", "a" * 65, "login\n",
])
def test_rejects_blank_ambiguous_or_out_of_scope_application_identifiers(application):
    with pytest.raises(CheckError, match="CREDENTIAL_LOGIN_APPLICATION_ID must"):
        validate({"MARTY_ORG_ID": ORGANIZATION, "CREDENTIAL_LOGIN_APPLICATION_ID": application})


@pytest.mark.parametrize("name", REMOVED_SETTINGS)
@pytest.mark.parametrize("value", ["", "  ", "false", "private-retired-setting-value"])
def test_any_presence_of_a_retired_setting_is_rejected_without_echoing_its_value(name, value):
    with pytest.raises(CheckError, match="Remove obsolete credential-login settings") as failure:
        validate({"MARTY_ORG_ID": ORGANIZATION, name: value})
    assert name in str(failure.value)
    assert "private-retired-setting-value" not in str(failure.value)


@pytest.mark.parametrize("body,ready", [
    ('<h1>Sign in with Open Badge Credential</h1><div data-nonce="fresh-nonce"></div>', True),
    ('<h1>Sign in with Open Badge Credential</h1>', False),
    ('<h1>Sign-in unavailable</h1><div data-nonce="fresh-nonce"></div>', False),
])
def test_live_readiness_still_requires_a_bootstrapped_gateway_login_page(monkeypatch, body, ready):
    class Response:
        headers = {"Content-Type": "text/html; charset=utf-8"}

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return body.encode()

    def open_gateway(request, *, timeout):
        assert request.full_url == "http://127.0.0.1:19080/v1/auth/credential-login"
        assert request.get_header("Host") == "login.customer.example"
        assert request.get_header("X-forwarded-proto") == "https"
        assert timeout == 10
        return Response()

    monkeypatch.setattr(urllib.request, "urlopen", open_gateway)
    probe = CHECK["validate_credential_login_page"]
    if ready:
        assert probe({"PUBLIC_DOMAIN": "login.customer.example"}) == "page=ready flow_bootstrap=ok"
    else:
        with pytest.raises(CheckError):
            probe({"PUBLIC_DOMAIN": "login.customer.example"})
