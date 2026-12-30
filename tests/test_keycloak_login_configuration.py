"""Exercise effective login policy and secret delivery through the real setup script."""

import json
import os
from pathlib import Path
import subprocess

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
MATCHING = '{"registrationAllowed":false,"verifyEmail":false,"resetPasswordAllowed":false}'
AUTH_TIME_MAPPER = {
    "id": "77d88d3d-5860-44f1-9598-5b528566fd4a", "name": "marty-auth-time",
    "protocol": "openid-connect", "protocolMapper": "oidc-usersessionmodel-note-mapper",
    "config": {"user.session.note": "AUTH_TIME", "claim.name": "auth_time",
               "jsonType.label": "long", "id.token.claim": "true",
               "access.token.claim": "false", "userinfo.token.claim": "false"},
}
AUTH_TIME_SETUP = 'get_client_uuid() { echo fixture-ui-client; }; configure_marty_ui_auth_time'

PASSKEY_POLICY = {
    "RpId": "login.example.test", "RpEntityName": "ElevenID",
    "SignatureAlgorithms": ["ES256", "RS256"],
    "UserVerificationRequirement": "required", "ResidentKey": "required",
    "AttestationConveyancePreference": "none", "AuthenticatorAttachment": "not specified",
    "Mediation": "conditional",
}


def passkey_readbacks(version="26.8.3"):
    return [json.dumps({"systemInfo": {"version": version}}),
            '{"webAuthnPolicyPasswordlessRpId":""}',
            *[json.dumps({"webAuthnPolicyPasswordless" + key: value})
              for key, value in PASSKEY_POLICY.items()],
            '{"enabled":true}', '{"defaultAction":false}',
            '{"webAuthnPolicyPasswordlessPasskeysEnabled":true}']


def run_setup(tmp_path, function, *, readback=MATCHING, readbacks=None, update_exit=0, **settings):
    source = (ROOT / "scripts/setup-keycloak.sh").read_text(encoding="utf-8")
    assert source.rstrip().endswith('main "$@"')
    script = tmp_path / "setup.sh"
    script.write_text(source.rsplit('main "$@"', 1)[0] + function + "\n", encoding="utf-8")
    stub = tmp_path / "kcadm"
    stub.write_text(
        """#!/usr/bin/env python3
import json, os, pathlib, stat, sys
args = sys.argv[1:]
record = {"args": args}
if '-f' in args:
    path = pathlib.Path(args[args.index('-f') + 1])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    record.update(payload=json.loads(path.read_text()), payload_path=str(path))
    # A noisy admin client must not disclose credential-bearing responses.
    print(path.read_text())
    print(path.read_text(), file=sys.stderr)
with open(os.environ['TEST_CALLS'], 'a', encoding='utf-8') as handle:
    handle.write(json.dumps(record) + '\\n')
if args[0] == 'get':
    sequence = json.loads(os.environ['TEST_READBACK_SEQUENCE'])
    count = sum(json.loads(line)['args'][0] == 'get' for line in pathlib.Path(os.environ['TEST_CALLS']).read_text().splitlines())
    value = sequence[count - 1] if sequence else os.environ['TEST_READBACK']
    if value == '__unavailable__':
        sys.exit(1)
    print(value)
    sys.exit(0)
sys.exit(int(os.environ['TEST_UPDATE_EXIT']))
""",
        encoding="utf-8",
    )
    stub.chmod(0o700)
    calls_path = tmp_path / "calls.jsonl"
    result = subprocess.run(
        ["bash", "-x", str(script)],
        env={
            "PATH": os.environ["PATH"],
            "KCADM_PATH": str(stub),
            "KEYCLOAK_SETUP_STRICT": "true",
            "KEYCLOAK_USER_REGISTRATION_ENABLED": "false",
            "KEYCLOAK_VERIFY_EMAIL": "false",
            "KEYCLOAK_RESET_PASSWORD_ENABLED": "false",
            "TEST_READBACK": readback,
            "TEST_READBACK_SEQUENCE": json.dumps(readbacks or []),
            "TEST_UPDATE_EXIT": str(update_exit),
            "TEST_CALLS": str(calls_path),
            **settings,
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    calls = [json.loads(line) for line in calls_path.read_text().splitlines()] if calls_path.exists() else []
    return result, calls


@pytest.mark.parametrize("existing", [False, True])
def test_auth_timestamp_mapper_is_created_or_reconciled_and_verified(tmp_path, existing):
    prior = [{"id": AUTH_TIME_MAPPER["id"]}] if existing else []
    result, calls = run_setup(tmp_path, AUTH_TIME_SETUP,
                             readbacks=[json.dumps(prior), json.dumps(AUTH_TIME_MAPPER)])
    assert result.returncode == 0, result.stderr
    assert [c["args"][0] for c in calls] == ["get", "update" if existing else "create", "get"]
    payload = calls[1]["payload"]
    assert payload == {**AUTH_TIME_MAPPER, "consentRequired": False}
    assert calls[-1]["args"][1].endswith("/" + AUTH_TIME_MAPPER["id"])
    assert "configured and verified" in result.stdout


@pytest.mark.parametrize("field", list(AUTH_TIME_MAPPER["config"]))
def test_auth_timestamp_mapper_rejects_missing_or_changed_claim_settings(tmp_path, field):
    final = json.loads(json.dumps(AUTH_TIME_MAPPER))
    final["config"][field] += " "  # Values must not be normalized into acceptance.
    result, _ = run_setup(tmp_path, AUTH_TIME_SETUP,
                          readbacks=["[]", json.dumps(final)])
    assert result.returncode != 0
    assert "configured and verified" not in result.stdout


@pytest.mark.parametrize("readbacks,update_exit", [
    (["__unavailable__"], 0), (["[]"], 1),
    (["[]", "__unavailable__"], 0), (["[]", "{}"], 0),
])
def test_auth_timestamp_mapper_fails_closed_on_admin_failure(tmp_path, readbacks, update_exit):
    result, _ = run_setup(tmp_path, AUTH_TIME_SETUP, readbacks=readbacks, update_exit=update_exit)
    assert result.returncode != 0
    assert "configured and verified" not in result.stdout


def test_fresh_imports_and_helm_include_provider_owned_authentication_time():
    for relative in ("config/keycloak/11id-realm.json", "deploy/helm/marty/files/keycloak/11id-realm.json"):
        realm = json.loads((ROOT / relative).read_text(encoding="utf-8"))
        client = next(c for c in realm["clients"] if c["clientId"] == "marty-ui")
        mapper = next(m for m in client["protocolMappers"] if m["id"] == AUTH_TIME_MAPPER["id"])
        assert mapper == {**AUTH_TIME_MAPPER, "consentRequired": False}
    assert (ROOT / "scripts/setup-keycloak.sh").read_bytes() == (
        ROOT / "deploy/helm/marty/files/keycloak/setup-keycloak.sh").read_bytes()


@pytest.mark.parametrize("version", ["26.8.0", "26.8.3"])
def test_passkeys_enable_only_after_policy_and_optional_enrollment_are_verified(tmp_path, version):
    result, calls = run_setup(
        tmp_path, "configure_passkey_login", readbacks=passkey_readbacks(version),
        KEYCLOAK_PASSKEYS_ENABLED="true", KEYCLOAK_PASSKEY_RP_ID="login.example.test",
    )
    assert result.returncode == 0, result.stderr
    updates = [call["args"] for call in calls if call["args"][0] == "update"]
    assert len(updates) == 3
    assert 'webAuthnPolicyPasswordlessResidentKey=required' in updates[0]
    assert 'webAuthnPolicyPasswordlessUserVerificationRequirement=required' in updates[0]
    assert 'webAuthnPolicyPasswordlessSignatureAlgorithms=["ES256","RS256"]' in updates[0]
    assert updates[1][1] == 'authentication/required-actions/webauthn-register-passwordless'
    assert 'defaultAction=false' in updates[1]
    assert 'enabled=true' in updates[1]
    assert 'webAuthnPolicyPasswordlessPasskeysEnabled=true' in updates[2]
    assert all('delete' not in call['args'] for call in calls)
    assert all('browserFlow=' not in ' '.join(call['args']) for call in calls)


@pytest.mark.parametrize("index", range(2, 13))
def test_passkeys_never_claim_success_on_incomplete_or_ignored_readback(tmp_path, index):
    readbacks = passkey_readbacks()
    readbacks[index] = '{}'
    result, _ = run_setup(
        tmp_path, "configure_passkey_login", readbacks=readbacks,
        KEYCLOAK_PASSKEYS_ENABLED="true", KEYCLOAK_PASSKEY_RP_ID="login.example.test",
    )
    assert result.returncode != 0
    assert 'configured and verified' not in result.stdout


def test_passkey_rollback_only_disables_login_and_retains_policy_and_credentials(tmp_path):
    result, calls = run_setup(
        tmp_path, "configure_passkey_login",
        readbacks=[passkey_readbacks()[0], '{"webAuthnPolicyPasswordlessPasskeysEnabled":false}'],
        KEYCLOAK_PASSKEYS_ENABLED="false",
    )
    assert result.returncode == 0, result.stderr
    assert [call['args'][0] for call in calls] == ['get', 'update', 'get']
    assert calls[1]['args'] == ['update', 'realms/11id', '-s',
                              'webAuthnPolicyPasswordlessPasskeysEnabled=false']


def test_passkey_policy_readback_preserves_whitespace_inside_string_values(tmp_path):
    readbacks = passkey_readbacks()
    readbacks[8] = '{"webAuthnPolicyPasswordlessAuthenticatorAttachment":"notspecified"}'
    result, _ = run_setup(tmp_path, "configure_passkey_login", readbacks=readbacks,
                          KEYCLOAK_PASSKEYS_ENABLED="true", KEYCLOAK_PASSKEY_RP_ID="login.example.test")
    assert result.returncode != 0
    assert 'AuthenticatorAttachment' in result.stderr


def test_unselected_passkey_configuration_preserves_legacy_realms(tmp_path):
    result, calls = run_setup(tmp_path, "configure_passkey_login")
    assert result.returncode == 0
    assert calls == []


@pytest.mark.parametrize("rp", ['', 'https://login.example.test', 'login.example.test:443',
                                    'LOGIN.example.test', 'login..example.test', 'login.example.test.',
                                    '-login.example.test', 'a' * 64 + '.test'])
def test_invalid_passkey_rp_cannot_mutate_realm(tmp_path, rp):
    result, calls = run_setup(tmp_path, "configure_passkey_login",
                              KEYCLOAK_PASSKEYS_ENABLED="true", KEYCLOAK_PASSKEY_RP_ID=rp)
    assert result.returncode != 0
    assert calls == []


def test_passkey_rp_change_is_refused_before_mutation(tmp_path):
    result, calls = run_setup(
        tmp_path, "configure_passkey_login",
        readbacks=[passkey_readbacks()[0], '{"webAuthnPolicyPasswordlessRpId":"old.example.test"}',
                   '{"webAuthnPolicyPasswordlessRpId":"old.example.test"}'],
        KEYCLOAK_PASSKEYS_ENABLED="true", KEYCLOAK_PASSKEY_RP_ID="login.example.test",
    )
    assert result.returncode != 0
    assert all(call['args'][0] == 'get' for call in calls)


@pytest.mark.parametrize("version", ["25.0.0", "26.8.1", "26.8.2", "26.8.4", "26.9.0"])
def test_unqualified_keycloak_version_cannot_silently_ignore_passkey_fields(tmp_path, version):
    result, calls = run_setup(tmp_path, "configure_passkey_login",
                              readback=json.dumps({"systemInfo": {"version": version}}),
                              KEYCLOAK_PASSKEYS_ENABLED="false")
    assert result.returncode != 0
    assert len(calls) == 1


@pytest.mark.parametrize("update_exit", [0, 1])
def test_login_success_requires_matching_readback_without_repeating_update(tmp_path, update_exit):
    result, calls = run_setup(tmp_path, "configure_realm_login_settings", update_exit=update_exit)
    assert result.returncode == 0, result.stderr
    assert [call["args"][0] for call in calls] == ["update", "get"]
    assert calls[1]["args"][-1] == "registrationAllowed,verifyEmail,resetPasswordAllowed"
    assert "registrationAllowed=false" in calls[0]["args"]
    assert "verifyEmail=false" in calls[0]["args"]
    assert "resetPasswordAllowed=false" in calls[0]["args"]
    assert "configured and verified" in result.stdout


@pytest.mark.parametrize("update_exit", [0, 1])
@pytest.mark.parametrize("readback", [
    "__unavailable__",
    "",
    "{}",
    '{"registrationAllowed":true,"verifyEmail":false,"resetPasswordAllowed":false}',
    '{"registrationAllowed":true,"verifyEmail":false}',
    '{"registrationAllowed":"true","verifyEmail":false,"resetPasswordAllowed":false}',
    '{"registrationAllowed":true,"registrationAllowed":true,"resetPasswordAllowed":false}',
    '{"registrationAllowed":trueish,"verifyEmail":false,"resetPasswordAllowed":false}',
])
def test_unknown_incomplete_or_mismatching_login_policy_fails(tmp_path, update_exit, readback):
    result, calls = run_setup(tmp_path, "configure_realm_login_settings", readback=readback, update_exit=update_exit)
    assert result.returncode != 0
    assert [call["args"][0] for call in calls] == ["update", "get"]
    assert "configured and verified" not in result.stdout


def test_explicit_closed_registration_and_email_policy_are_preserved(tmp_path):
    result, calls = run_setup(
        tmp_path,
        "configure_realm_login_settings",
        readback='{ "resetPasswordAllowed": true, "registrationAllowed": false, "verifyEmail": true }',
        KEYCLOAK_USER_REGISTRATION_ENABLED="false",
        KEYCLOAK_VERIFY_EMAIL="true",
        KEYCLOAK_RESET_PASSWORD_ENABLED="true",
    )
    assert result.returncode == 0, result.stderr
    assert "registrationAllowed=false" in calls[0]["args"]
    assert "verifyEmail=true" in calls[0]["args"]
    assert "resetPasswordAllowed=true" in calls[0]["args"]


@pytest.mark.parametrize("update_exit", [0, 1])
@pytest.mark.parametrize("provider", ["smtp", "api"])
def test_provider_credentials_use_private_removed_payload_and_never_logs_or_argv(tmp_path, provider, update_exit):
    credential = 'fixture-private-credential-"quoted"-\\literal'
    if provider == "smtp":
        function = "configure_realm_smtp_settings"
        settings = {"KEYCLOAK_SMTP_HOST": "mail.example.test", "KEYCLOAK_SMTP_PORT": "587", "KEYCLOAK_SMTP_FROM": "accounts@example.test", "KEYCLOAK_SMTP_FROM_DISPLAY_NAME": 'Account "Support"', "KEYCLOAK_SMTP_USERNAME": "fixture-private-smtp-user", "KEYCLOAK_SMTP_PASSWORD": credential, "KEYCLOAK_SMTP_STARTTLS": "true", "KEYCLOAK_SMTP_SSL": "false"}
        expected = {"smtpServer": {"host": settings["KEYCLOAK_SMTP_HOST"], "port": "587", "from": settings["KEYCLOAK_SMTP_FROM"], "fromDisplayName": settings["KEYCLOAK_SMTP_FROM_DISPLAY_NAME"], "auth": "true", "ssl": "false", "starttls": "true", "user": settings["KEYCLOAK_SMTP_USERNAME"], "password": credential}}
    else:
        function = "get_client_uuid() { echo retained-api-client; }; configure_marty_api_secret"
        settings = {"MARTY_API_CLIENT_SECRET": credential}
        expected = {"secret": credential}
    result, calls = run_setup(tmp_path, function, update_exit=update_exit, **settings)
    assert (result.returncode == 0) == (update_exit == 0), result.stderr
    assert len(calls) == 1
    mutation = next(call for call in calls if "payload" in call)
    assert mutation["payload"] == expected
    assert "--merge" in mutation["args"]
    assert not Path(mutation["payload_path"]).exists()
    combined = result.stdout + result.stderr + json.dumps(mutation["args"])
    assert "fixture-private" not in combined


@pytest.mark.parametrize("settings", [
    {"KEYCLOAK_SOCIAL_LOGIN_ENABLED": "true"},
    {"GOOGLE_CLIENT_ID": "fixture-private-client", "GOOGLE_CLIENT_SECRET": "fixture-private-secret"},
])
def test_global_provider_selection_is_rejected_before_credentials_are_used(tmp_path, settings):
    result, calls = run_setup(tmp_path, "configure_google_idp", **settings)
    assert result.returncode != 0
    assert calls == []
    assert "organization" in result.stderr
    assert "fixture-private" not in result.stdout + result.stderr


def test_legacy_global_provider_is_disabled_without_deleting_links(tmp_path):
    result, calls = run_setup(tmp_path, "configure_google_idp", readback='{"enabled":true}')
    assert result.returncode == 0, result.stderr
    assert [call["args"][0] for call in calls] == ["get", "update"]
    assert "enabled=false" in calls[-1]["args"]


def test_identity_first_selection_is_rejected_before_configuration(tmp_path):
    result, calls = run_setup(tmp_path, "configure_managed_authentication",
                             KEYCLOAK_ORGANIZATION_IDENTITY_FIRST_ENABLED="true")
    assert result.returncode != 0
    assert calls == []


def test_self_registration_is_rejected_before_configuration(tmp_path):
    result, calls = run_setup(tmp_path, "configure_realm_login_settings",
                             KEYCLOAK_USER_REGISTRATION_ENABLED="true")
    assert result.returncode != 0
    assert calls == []


@pytest.mark.parametrize("client", ["ui", "api"])
def test_required_client_missing_fails_configuration(tmp_path, client):
    function = "configure_marty_ui_redirect_uris" if client == "ui" else "configure_marty_api_secret"
    result, calls = run_setup(tmp_path, "get_client_uuid() { :; }; " + function,
                              MARTY_API_CLIENT_SECRET="fixture-private-api-secret", UI_BASE_URL="https://identity.example.test")
    assert result.returncode != 0
    assert calls == []
    assert "fixture-private" not in result.stdout + result.stderr


@pytest.mark.parametrize("readback", ["matching", "[]", "__unavailable__"])
def test_identity_first_organization_uses_literal_name_and_verified_creation(tmp_path, readback):
    name = 'Acme [Europe] "Accounts"'
    final = json.dumps([{"name": name}]) if readback == "matching" else readback
    result, calls = run_setup(
        tmp_path, "ensure_marty_org_exists", readbacks=["[]", final],
        MARTY_ORG_NAME=name, MARTY_ORG_DOMAIN="identity.example.test",
        KEYCLOAK_ORGANIZATION_IDENTITY_FIRST_ENABLED="true",
    )
    assert (result.returncode == 0) == (readback == "matching"), result.stderr
    assert [call["args"][0] for call in calls] == ["get", "create", "get"]
    assert calls[1]["payload"]["name"] == name
    assert not Path(calls[1]["payload_path"]).exists()


def test_identity_first_cannot_ignore_organization_creation_failure(tmp_path):
    result, calls = run_setup(tmp_path, "ensure_marty_org_exists", readback="[]", update_exit=1,
                              KEYCLOAK_ORGANIZATION_IDENTITY_FIRST_ENABLED="true")
    assert result.returncode != 0
    assert [call["args"][0] for call in calls] == ["get", "create"]
    assert not Path(calls[1]["payload_path"]).exists()


def test_production_compose_propagates_configuration_failure_through_real_wrapper(tmp_path):
    model = yaml.safe_load((ROOT / "docker-compose.selfhost.prod.yml").read_text())
    configured = model["services"]["keycloak-configurator"]["environment"]
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    setup = scripts / "setup-keycloak.sh"
    setup.write_text("#!/bin/sh\nexit 1\n")
    setup.chmod(0o700)
    (scripts / "load-secrets-env.sh").write_bytes((ROOT / "scripts/load-secrets-env.sh").read_bytes())
    wrapper = scripts / "wrapper.sh"
    wrapper.write_text((ROOT / "scripts/setup-keycloak-selfhost-production.sh").read_text().replace("/scripts/", str(scripts) + "/"))
    result = subprocess.run(
        ["bash", str(wrapper)],
        env={"PATH": os.environ["PATH"], "KEYCLOAK_SETUP_STRICT": configured.get("KEYCLOAK_SETUP_STRICT", "false"),
             "KEYCLOAK_ADMIN_PASSWORD": "fixture-private-admin", "MARTY_API_CLIENT_SECRET": "fixture-private-api",
             "KEYCLOAK_REMOVE_DEMO_USERS": "false"},
        capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 1
    assert "Keycloak setup failed and KEYCLOAK_SETUP_STRICT=true" in result.stderr
    assert "fixture-private" not in result.stdout + result.stderr


MANAGED_SETUP = """
managed_flow_id() { if [ "$1" = browser ]; then echo native-browser; else echo "$1-id"; fi; }
managed_subflow_id() { echo "$1-id"; }
ensure_managed_browser_copy() { echo native-browser-copy; }
get_client_uuid() { echo managed-client; }
# Model the Java collection helper at its process boundary. The shell still has
# to snapshot, compare, write and read back both collections before activation.
java() {
    [[ "$1" == -cp && "$3" == dev.marty.keycloak.flow.ManagedIssuerPolicyConfiguration ]] || return 1
    case "$4" in
        merge) [[ "$(cat "$6")" == '{}' ]] && echo '{"fixture":"'"$5"'"}' ;;
        unchanged|verify) cmp -s "$6" "$7" ;;
        *) return 1 ;;
    esac
}
configure_managed_authentication
"""
POLICY_READBACKS = ['{"systemInfo":{"version":"26.8.0"}}', "{}", "{}", "{}", "{}",
                    '{"fixture":"profiles"}', '{"fixture":"policies"}']
NATIVE = ("marty-flow-native-method,,REQUIRED,,0\n"
          ",true,REQUIRED,native-browser-copy,0\n"
          "auth-cookie,,ALTERNATIVE,,1")
ADMISSION = "marty-flow-admission,,REQUIRED,,0"
METHOD = ADMISSION + "\n,true,CONDITIONAL,marty-managed-native-v3-id,0"
MANAGED_WRAPPER = METHOD + "\nmarty-flow-completion,null,REQUIRED,null,0"


def managed_readbacks(wrapper=MANAGED_WRAPPER, *, priority=2000000000):
    return [*POLICY_READBACKS, "{}", '{"enabled":true}', '{"defaultAction":false}',
            json.dumps({"priority": priority}), "deny-access-authenticator,,REQUIRED,,0",
            "marty-flow-completion,,REQUIRED,,0", NATIVE, wrapper]


@pytest.mark.parametrize("version", ["26.8.0", "26.8.3"])
@pytest.mark.parametrize("create", [False, True])
def test_managed_wrapper_preserves_native_browser_and_gates_every_login(tmp_path, create, version):
    readbacks = managed_readbacks("" if create else MANAGED_WRAPPER)
    readbacks[0] = json.dumps({"systemInfo": {"version": version}})
    if create:
        readbacks.extend([ADMISSION, METHOD, MANAGED_WRAPPER])
    org = "00000000-0000-0000-0000-000000000123"
    result, calls = run_setup(tmp_path, MANAGED_SETUP, readbacks=readbacks,
                             AUTH_ORGANIZATION_ID=org, AUTH_APPLICATION_ID="oidc-login")
    assert result.returncode == 0, result.stderr
    profiles, policies, gate, client, tenant, realm = [
        call["args"] for call in calls if call["args"][0] == "update"
    ]
    assert profiles[1] == "client-policies/profiles"
    assert policies[1] == "client-policies/policies"
    assert "priority=2000000000" in gate
    assert "enabled=true" in gate and "defaultAction=false" in gate
    assert "authenticationFlowBindingOverrides={}" in client
    assert "directAccessGrantsEnabled=false" in client
    for grant in ("oauth2.device.authorization.grant.enabled", "oidc.ciba.grant.enabled",
                  "oauth2.jwt.authorization.grant.enabled", "standard.token.exchange.enabled"):
        assert f'attributes."{grant}"=false' in client
    assert 'attributes."marty.organization_id"=' + org in tenant
    assert "browserFlow=marty-managed-browser-v3" in realm
    assert "directGrantFlow=marty-managed-first-broker" in realm
    assert calls[-1]["args"] == realm
    creates = [call["args"] for call in calls if call["args"][0] == "create"]
    if create:
        admission, method, completion = creates
        assert "requirement=REQUIRED" in admission and "requirement=REQUIRED" in completion
        assert "requirement=CONDITIONAL" in method and "flowId=marty-managed-native-v3-id" in method
    else:
        assert creates == []
    assert all(call["args"][0] != "delete" for call in calls)


@pytest.mark.parametrize("changed", [
    MANAGED_WRAPPER.replace("marty-flow-admission,,REQUIRED", "marty-flow-admission,,ALTERNATIVE"),
    MANAGED_WRAPPER.replace("marty-managed-native-v3-id", "other-browser"),
    MANAGED_WRAPPER.replace("CONDITIONAL", "ALTERNATIVE"),
    MANAGED_WRAPPER + "\nauth-cookie,,ALTERNATIVE,,0",
])
def test_changed_managed_wrapper_cannot_enable_realm_sign_in(tmp_path, changed):
    result, calls = run_setup(tmp_path, MANAGED_SETUP, readbacks=managed_readbacks(changed))
    assert result.returncode != 0
    assert "Managed browser v3 differs" in result.stderr
    assert not any("browserFlow=" in arg for call in calls for arg in call["args"])


def test_managed_gate_priority_must_be_effective_before_browser_mutation(tmp_path):
    result, calls = run_setup(tmp_path, MANAGED_SETUP, readbacks=managed_readbacks(priority=1))
    assert result.returncode != 0
    assert "required-action gate is unavailable" in result.stderr
    assert not any("authentication/flows/" in arg or "browserFlow=" in arg for call in calls for arg in call["args"])


@pytest.mark.parametrize("parent_matches", [True, False])
def test_managed_native_flow_is_resolved_through_its_method_execution(tmp_path, parent_matches):
    method_id = "9107860c-a55f-451e-83f1-dedbe841be2f"
    parent_id = "086fc1c2-644f-42d0-92e8-22ff01e25d56"
    alias = "marty-managed-native-v3"
    readbacks = [
        f"{method_id},marty-flow-native-method,0\n"
        "9efd61e2-12f8-4d50-b3ae-c4ab24b22a3c,marty-flow-native-method,1",
        parent_id,
        f"{parent_id},{alias},basic-flow,false,false" if parent_matches else
        f"{parent_id},another-flow,basic-flow,false,false",
    ]
    result, calls = run_setup(tmp_path, f"ensure_managed_flow {alias} false", readbacks=readbacks)
    assert [call["args"][1] for call in calls] == [
        f"authentication/flows/{alias}/executions",
        f"authentication/executions/{method_id}",
        f"authentication/flows/{parent_id}",
    ]
    assert all(call["args"][0] == "get" for call in calls)
    if parent_matches:
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == parent_id
    else:
        assert result.returncode != 0
        assert "parent does not match" in result.stderr


@pytest.mark.parametrize("copied_graph_matches", [True, False])
def test_keycloak_browser_copy_uses_its_own_nested_flow(tmp_path, copied_graph_matches):
    source_rows = "auth-cookie,false,ALTERNATIVE,0,0,10\nauth-otp-form,false,REQUIRED,1,0,20"
    result, calls = run_setup(
        tmp_path,
        'managed_flow_id() { if [ "$1" = browser ]; then echo original; else echo copy; fi; }; '
        'ensure_managed_browser_copy',
        readbacks=[
            "original,browser,basic-flow,true,true",
            "copy,marty-managed-native-browser-v3,basic-flow,true,false",
            "copy,marty-managed-native-browser-v3,basic-flow,false,false",
            source_rows,
            source_rows if copied_graph_matches else source_rows.replace("auth-otp-form", "auth-cookie"),
        ],
    )
    updates = [call["args"] for call in calls if call["args"][0] == "update"]
    assert updates == [["update", "authentication/flows/copy", "-r", "11id", "-s", "topLevel=false"]]
    if copied_graph_matches:
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "copy"
    else:
        assert result.returncode != 0
        assert "Managed browser copy differs" in result.stderr


def test_managed_execution_readback_works_without_awk(tmp_path):
    result, calls = run_setup(
        tmp_path,
        "awk() { return 127; }; managed_execution_rows fixture",
        readback=("marty-flow-admission,null,REQUIRED,null,0\n"
                  "native-form,,REQUIRED,null,1\n"
                  "null,true,CONDITIONAL,native-flow,0"),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "marty-flow-admission,false,REQUIRED,",
        ",true,CONDITIONAL,native-flow",
    ]
    assert calls[0]["args"][:2] == ["get", "authentication/flows/fixture/executions"]


def test_unqualified_keycloak_cannot_mutate_managed_issuer_policy(tmp_path):
    result, calls = run_setup(
        tmp_path, MANAGED_SETUP, readback=json.dumps({"systemInfo": {"version": "26.8.4"}}),
    )
    assert result.returncode != 0
    assert "Managed issuer policy requires qualified Keycloak" in result.stderr
    assert [call["args"] for call in calls] == [["get", "serverinfo"]]


def test_changed_issuer_policy_prevents_browser_configuration(tmp_path):
    result, calls = run_setup(tmp_path, MANAGED_SETUP, readbacks=[*POLICY_READBACKS[:-1], "{}"])
    assert result.returncode != 0
    assert "policies readback differs" in result.stderr
    assert all(call["args"][1] in {"serverinfo", "client-policies/profiles", "client-policies/policies"}
               for call in calls)


def test_fresh_realms_deny_login_until_setup_and_preserve_builtin_required_actions():
    for relative in ("config/keycloak/11id-realm.json", "config/keycloak-kubernetes/11id-realm.json",
                     "keycloak/realm-export.json", "deploy/helm/marty/files/keycloak/11id-realm.json"):
        realm = json.loads((ROOT / relative).read_text())
        assert realm["browserFlow"] == "marty-managed-first-broker"
        assert realm["directGrantFlow"] == "marty-managed-first-broker"
        assert realm["registrationAllowed"] is False
        assert realm["identityProviders"] == realm["identityProviderMappers"] == []
        client = next(client for client in realm["clients"] if client["clientId"] == "marty-ui")
        assert client["attributes"]["oauth2.jwt.authorization.grant.enabled"] == "false"
        assert "requiredActions" not in realm  # Keycloak imports all its own default actions.
        flows = {flow["alias"]: flow for flow in realm["authenticationFlows"]}
        for alias, provider in (("marty-managed-first-broker", "deny-access-authenticator"),
                                ("marty-managed-post-broker", "marty-flow-completion")):
            executions = flows[alias]["authenticationExecutions"]
            assert len(executions) == 1
            assert executions[0]["authenticator"] == provider
            assert executions[0]["requirement"] == "REQUIRED"
        assert "11id-first-broker-login" not in flows
        for client in realm["clients"]:
            assert client["directAccessGrantsEnabled"] is False
            assert client["implicitFlowEnabled"] is False


def test_managed_client_rejects_uppercase_tenant_id_without_rewriting_it(tmp_path):
    org = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
    result, calls = run_setup(tmp_path, MANAGED_SETUP, readbacks=managed_readbacks(),
                             AUTH_ORGANIZATION_ID=org)
    assert result.returncode != 0
    assert "lowercase organization UUID" in result.stderr
    assert not any(org in " ".join(call["args"]) for call in calls)
