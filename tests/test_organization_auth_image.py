"""Bounded image-fixture helper checks; no Docker daemon or KMS is contacted."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from unittest.mock import call, patch

import pytest

from scripts import smoke_organization_auth_image as fixture


DATABASE_URL = (
    "postgresql://marty:fixture-password@127.0.0.1:15432/"
    "marty_organization_image_tls_test"
)
SERVICE_TOKEN = "fixture-service-token"


@pytest.fixture
def native_inputs(tmp_path: Path) -> dict[str, str]:
    values = {"MARTY_TEST_NATIVE_WORKLOAD_PROFILE": "organization-auth"}
    files = {
        "MARTY_TEST_ORGANIZATION_WORKLOAD_CA_CERT": b"workload public CA",
        "MARTY_TEST_ORGANIZATION_AUTH_CLIENT_WRONG_URI_CERT_FILE": b"wrong URI public certificate",
        "MARTY_TEST_POLICY_OWNER_TLS_KMS_TOKEN_FILE": b"policy owner secret",
        "BAO_TOKEN_FILE": b"administrator secret",
    }
    for prefix, role in ((fixture.CLIENT, "auth"), (fixture.SERVER, "organization")):
        values.update({
            prefix + "KMS_ADDR": "https://127.0.0.1:18200",
            prefix + "KMS_PROVIDER": "openbao-transit",
            prefix + "KMS_KEY_NAME": role + "-scoped-key",
            prefix + "KMS_KEY_VERSION": "1",
        })
        files.update({
            prefix + "CERT_FILE": (role + " public certificate").encode(),
            prefix + "KMS_CA_CERT_FILE": (role + " KMS public CA").encode(),
            prefix + "KMS_TOKEN_FILE": (role + " scoped token").encode(),
        })
    for index, (name, data) in enumerate(files.items()):
        path = tmp_path / f"native-input-{index}"
        path.write_bytes(data)
        values[name] = str(path)
    values.update({
        "BAO_TOKEN": "administrator inline secret",
        "VAULT_TOKEN": "another administrator secret",
        "DATABASE_URL": "postgresql://owner:owner-secret@unrelated.invalid/owner",
        fixture.CLIENT + "KMS_TOKEN": "unselected client inline token",
        fixture.SERVER + "KMS_TOKEN": "unselected server inline token",
    })
    return values


def prepare(values: dict[str, str]):
    return fixture.materials(values, DATABASE_URL, SERVICE_TOKEN, 19002, 19003)


def test_materials_read_only_scoped_inputs_and_separate_server_from_client(native_inputs):
    with patch.object(fixture, "regular_file", wraps=fixture.regular_file) as read:
        server_files, client_files, service, probe = prepare(native_inputs)
    assert {entry.args[1] for entry in read.call_args_list} == {
        "MARTY_TEST_ORGANIZATION_WORKLOAD_CA_CERT",
        "MARTY_TEST_ORGANIZATION_AUTH_CLIENT_WRONG_URI_CERT_FILE",
        *(prefix + suffix for prefix in (fixture.CLIENT, fixture.SERVER)
          for suffix in ("CERT_FILE", "KMS_CA_CERT_FILE", "KMS_TOKEN_FILE")),
    }
    assert read.call_count == 8
    assert server_files == {
        "workload-ca.pem": b"workload public CA",
        "service-token": SERVICE_TOKEN.encode(),
        "identity.pem": b"organization public certificate",
        "kms-ca.pem": b"organization KMS public CA",
        "signer-token": b"organization scoped token",
        "database-url": DATABASE_URL.encode(),
    }
    assert client_files == {
        "workload-ca.pem": b"workload public CA",
        "service-token": SERVICE_TOKEN.encode(),
        "identity.pem": b"auth public certificate",
        "wrong-uri.pem": b"wrong URI public certificate",
        "kms-ca.pem": b"auth KMS public CA",
        "signer-token": b"auth scoped token",
    }
    assert set(service) == {
        "ENVIRONMENT", "DATABASE_URL_FILE", "GRPC_SERVICE_TOKEN_FILE",
        "ORGANIZATION_HTTP_ADDR", "ORGANIZATION_GRPC_ADDR",
        "ORGANIZATION_AUTH_GRPC_ADDR", "ORGANIZATION_AUTH_GRPC_CA_CERT",
        "GRPC_WORKLOAD_TLS_SERVER_CERT", "GRPC_WORKLOAD_TLS_SERVER_KMS_CA_CERT",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE", "ES_GRPC_TARGET",
        "ES_GRPC_TIMEOUT_SECONDS", "GRPC_WORKLOAD_TLS_SERVER_KMS_ADDR",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_NAME", "GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_VERSION",
    }
    assert set(probe) == {
        "MARTY_TEST_NATIVE_WORKLOAD_PROFILE", "MARTY_TEST_ORGANIZATION_PACKAGED_FIXTURE",
        "MARTY_TEST_ORGANIZATION_PACKAGED_PRIVATE_TARGET",
        "MARTY_TEST_ORGANIZATION_PACKAGED_ORDINARY_TARGET",
        "MARTY_TEST_ORGANIZATION_PACKAGED_SERVICE_TOKEN_FILE",
        "ORGANIZATION_POSTGRES_TEST_URL", "MARTY_TEST_ORGANIZATION_WORKLOAD_CA_CERT",
        "MARTY_TEST_ORGANIZATION_AUTH_CLIENT_WRONG_URI_CERT_FILE",
        *(fixture.CLIENT + suffix for suffix in (
            "CERT_FILE", "KMS_CA_CERT_FILE", "KMS_TOKEN_FILE", "KMS_ADDR",
            "KMS_KEY_NAME", "KMS_KEY_VERSION", "KMS_PROVIDER",
        )),
    }
    assert service["GRPC_WORKLOAD_TLS_SERVER_KMS_KEY_NAME"] == "organization-scoped-key"
    assert probe[fixture.CLIENT + "KMS_KEY_NAME"] == "auth-scoped-key"
    assert probe["ORGANIZATION_POSTGRES_TEST_URL"] == DATABASE_URL
    assert probe["MARTY_TEST_ORGANIZATION_PACKAGED_PRIVATE_TARGET"] == "https://127.0.0.1:19003"
    assert probe["MARTY_TEST_ORGANIZATION_PACKAGED_ORDINARY_TARGET"] == "https://127.0.0.1:19002"
    for environment in (service, probe):
        for name, value in environment.items():
            if name.endswith(("_FILE", "_CERT")):
                assert value.startswith(fixture.MOUNT + "/")
        assert not any("TOKEN" in name and not name.endswith("_FILE") for name in environment)


def test_normal_entrypoint_loader_consumes_database_and_service_token_files(native_inputs, tmp_path):
    shell = shutil.which("sh")
    if shell is None:
        pytest.skip("The Linux image's secret loader requires a POSIX shell")
    server_files, _, service, _ = prepare(native_inputs)
    mount = tmp_path / "mounted-server"
    mount.mkdir()
    for name, data in server_files.items():
        (mount / name).write_bytes(data)
    environment = {
        "PATH": os.defpath,
        **{name: value.replace(fixture.MOUNT, str(mount)) for name, value in service.items()},
    }
    assert "DATABASE_URL" not in environment
    assert "GRPC_SERVICE_TOKEN" not in environment
    result = subprocess.run(
        [shell, "-c", '. "$1" && test "$DATABASE_URL" = "$2" '
         '&& test "$GRPC_SERVICE_TOKEN" = "$3" '
         '&& test "${DATABASE_URL_FILE+x}" != x '
         '&& test "${GRPC_SERVICE_TOKEN_FILE+x}" != x',
         "fixture-loader", str(fixture.ROOT / "scripts/load-secrets-env.sh"),
         DATABASE_URL, SERVICE_TOKEN],
        env=environment, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stdout


@pytest.mark.parametrize("profile", [None, "policy-flow", "unknown"])
def test_profile_is_required_before_any_file_or_docker_access(native_inputs, profile):
    if profile is None:
        del native_inputs["MARTY_TEST_NATIVE_WORKLOAD_PROFILE"]
    else:
        native_inputs["MARTY_TEST_NATIVE_WORKLOAD_PROFILE"] = profile
    with patch.object(fixture, "regular_file") as read, patch.object(fixture, "docker") as docker:
        with pytest.raises(RuntimeError, match="profile"):
            prepare(native_inputs)
        with patch.dict(fixture.os.environ, native_inputs, clear=True):
            with pytest.raises(RuntimeError, match="profile"):
                fixture.qualify("unused-service", "unused-probe")
    read.assert_not_called()
    docker.assert_not_called()


@pytest.mark.parametrize("prefix", [fixture.CLIENT, fixture.SERVER])
@pytest.mark.parametrize("setting,value", [
    ("KMS_ADDR", "http://127.0.0.1:18200"),
    ("KMS_ADDR", "https://provider.example:18200"),
    ("KMS_ADDR", "https://user:password@127.0.0.1:18200"),
    ("KMS_ADDR", "https://127.0.0.1"),
    ("KMS_ADDR", "https://127.0.0.1:18200/v1"),
    ("KMS_ADDR", "https://127.0.0.1:18200?token=unselected"),
    ("KMS_ADDR", "https://127.0.0.1:18200#unselected"),
    ("KMS_PROVIDER", "another-provider"),
    ("KMS_KEY_VERSION", "2"),
    ("KMS_KEY_NAME", "another/key"),
    ("KMS_KEY_NAME", ""),
])
def test_both_signers_are_validated_before_file_reads(native_inputs, prefix, setting, value):
    native_inputs[prefix + setting] = value
    with patch.object(fixture, "regular_file") as read:
        with pytest.raises(RuntimeError, match="native.*signer"):
            prepare(native_inputs)
    read.assert_not_called()


def test_signers_must_share_the_native_endpoint_before_file_reads(native_inputs):
    native_inputs[fixture.SERVER + "KMS_ADDR"] = "https://127.0.0.1:18201"
    with patch.object(fixture, "regular_file") as read:
        with pytest.raises(RuntimeError, match="both workload signers"):
            prepare(native_inputs)
    read.assert_not_called()


def test_same_scoped_token_cannot_be_shared_by_server_and_client(native_inputs):
    native_inputs[fixture.SERVER + "KMS_TOKEN_FILE"] = native_inputs[fixture.CLIENT + "KMS_TOKEN_FILE"]
    with pytest.raises(RuntimeError, match="distinct scoped signer tokens"):
        prepare(native_inputs)


def test_archive_is_flat_regular_read_only_material_owned_by_runtime_user():
    files = {"identity.pem": b"public certificate", "signer-token": b"scoped token"}
    with tarfile.open(fileobj=io.BytesIO(fixture.archive(files)), mode="r:") as bundle:
        members = bundle.getmembers()
        assert {entry.name for entry in members} == set(files)
        for entry in members:
            assert entry.isfile() and not entry.linkname
            assert entry.uid == entry.gid == 10001
            assert entry.mode == 0o400
            assert entry.size == len(files[entry.name])
            assert bundle.extractfile(entry).read() == files[entry.name]


@pytest.mark.parametrize("name", ["../signer-token", "/signer-token", "dir/signer-token", "a\\b", "bad\nname", ""])
def test_archive_rejects_non_flat_or_unexpected_names(name):
    with pytest.raises(RuntimeError, match="fixture file name"):
        fixture.archive({name: b"unused"})


@pytest.mark.parametrize("field,value", [
    ("Name", "/another-container"),
    ("marker", "another-fixture"),
    ("marker", None),
    ("Id", "not-an-immutable-container-id"),
])
def test_container_cleanup_refuses_changed_ownership(field, value):
    record = {"Name": "/owned", "Id": "a" * 64,
              "Config": {"Labels": {fixture.LABEL: "owned-marker"}}}
    if field == "marker":
        record["Config"]["Labels"][fixture.LABEL] = value
    else:
        record[field] = value
    with patch.object(fixture, "docker", return_value=subprocess.CompletedProcess(
        [], 0, json.dumps([record]).encode(), b"",
    )) as docker:
        with pytest.raises(RuntimeError, match="not owned"):
            fixture.remove_container("owned", "owned-marker")
    docker.assert_called_once_with("inspect", "owned", check=False)


def test_owned_container_cleanup_removes_the_inspected_exact_id():
    record = {"Name": "/owned", "Id": "a" * 64,
              "Config": {"Labels": {fixture.LABEL: "owned-marker"}}}
    with patch.object(fixture, "docker", return_value=subprocess.CompletedProcess(
        [], 0, json.dumps([record]).encode(), b"",
    )) as docker:
        fixture.remove_container("owned", "owned-marker")
    assert docker.call_args_list == [
        call("inspect", "owned", check=False),
        call("rm", "--force", "--volumes", record["Id"], timeout=20),
    ]


def test_missing_container_cleanup_does_not_remove_a_name():
    with patch.object(fixture, "docker", return_value=subprocess.CompletedProcess([], 1, b"", b"")) as docker:
        fixture.remove_container("absent", "owned-marker")
    docker.assert_called_once_with("inspect", "absent", check=False)


@pytest.mark.parametrize("record", [
    {"Name": "another-volume", "Labels": {fixture.LABEL: "owned-marker"}},
    {"Name": "owned", "Labels": {fixture.LABEL: "another-fixture"}},
    {"Name": "owned", "Labels": {}},
])
def test_volume_cleanup_refuses_changed_ownership(record):
    with patch.object(fixture, "output", return_value=json.dumps([record])) as inspect, \
            patch.object(fixture, "docker") as docker:
        with pytest.raises(RuntimeError, match="not owned"):
            fixture.remove_volume("owned", "owned-marker")
    inspect.assert_called_once_with("volume", "inspect", "owned")
    docker.assert_not_called()


def test_owned_volume_cleanup_removes_only_the_verified_volume():
    record = {"Name": "owned", "Labels": {fixture.LABEL: "owned-marker"}}
    with patch.object(fixture, "output", return_value=json.dumps([record])), \
            patch.object(fixture, "docker") as docker:
        fixture.remove_volume("owned", "owned-marker")
    docker.assert_called_once_with("volume", "rm", "owned", timeout=20)


def test_failure_diagnostics_redact_owned_logs_without_suppressing_failure(capsys):
    record = {"Name": "/owned", "Id": "a" * 64,
              "Config": {"Labels": {fixture.LABEL: "owned-marker"}}}
    responses = [
        subprocess.CompletedProcess([], 0, json.dumps([record]).encode(), b""),
        subprocess.CompletedProcess([], 0, b"failed with fixture-secret", b""),
    ]
    with patch.object(fixture, "docker", side_effect=responses) as docker:
        report = fixture.diagnostics(["owned"], "owned-marker", ["fixture-secret", ""])
        assert report(RuntimeError, RuntimeError("original failure"), None) is False
    logged = capsys.readouterr().err
    assert "fixture-secret" not in logged
    assert "failed with [fixture secret]" in logged
    assert docker.call_args_list[-1] == call("logs", "--tail", "60", record["Id"], check=False)


def test_diagnostic_failure_does_not_replace_the_qualification_error(capsys):
    with patch.object(fixture, "docker", side_effect=subprocess.TimeoutExpired("docker", 45)):
        report = fixture.diagnostics(["owned"], "owned-marker", [])
        assert report(RuntimeError, RuntimeError("original failure"), None) is False
    assert "Could not collect owned fixture logs" in capsys.readouterr().err


@pytest.mark.parametrize("name,value", [
    ("", "value"), ("lowercase", "value"), ("1_NAME", "value"),
    ("NAME=OTHER", "value"), ("NAME\nOTHER", "value"),
    ("VALID_NAME", "one\ntwo"), ("VALID_NAME", "one\rtwo"),
    ("VALID_NAME", "one\0two"),
])
def test_invalid_environment_entry_fails_before_replacing_any_file(tmp_path, name, value):
    path = tmp_path / "fixture.env"
    path.write_bytes(b"untouched existing contents")
    with pytest.raises(RuntimeError, match="environment entry"):
        fixture.env_file(path, {"FIRST_VALID": "value", name: value})
    assert path.read_bytes() == b"untouched existing contents"


def test_environment_file_preserves_values_literally_and_restricts_permissions(tmp_path):
    path = tmp_path / "fixture.env"
    value = "literal = # ' $VALUE $(unexecuted)"
    assert fixture.env_file(path, {"VALID_NAME": value, "EMPTY": ""}) == path
    assert path.read_text() == f"VALID_NAME={value}\nEMPTY=\n"
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600


def test_store_wait_requires_final_postgres_tcp_listener_before_redis():
    probe = call("exec", "pg", "pg_isready", "-h", "127.0.0.1",
                 "-U", "marty", "-d", fixture.DATABASE, check=False)
    ping = call("exec", "cache", "redis-cli", "ping", check=False)
    with patch.object(fixture, "docker", side_effect=[
        subprocess.CompletedProcess([], 2),
        subprocess.CompletedProcess([], 0),
        subprocess.CompletedProcess([], 0, stdout=b"PONG\n"),
    ]) as run, patch.object(fixture.time, "sleep") as sleep:
        fixture.wait_for_stores("pg", "cache")
    assert run.call_args_list == [probe, probe, ping]
    sleep.assert_called_once_with(0.25)
