"""The shared service image must expose only allowlisted Rust executables."""

from pathlib import Path
import re

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
RUST_SERVICES = {
    "applicant": "marty-applicant",
    "auth": "marty-auth",
    "compliance_profile": "marty-compliance-profile",
    "credential_template": "marty-credential-template",
    "deployment_profile": "marty-deployment-profile",
    "device_registration": "marty-device-registration",
    "event_stream": "marty-event-stream",
    "flow": "marty-flow",
    "gateway": "marty-gateway",
    "issuance_native": "marty-issuance-service",
    "notification": "marty-notification",
    "oidf_keyless_edge": "marty-oidf-keyless-edge",
    "organization": "marty-organization",
    "passport_beta_bureau": "marty-passport-beta-bureau",
    "passport_provider_ingress": "marty-passport-provider-ingress",
    "passport_callback_signer": "marty-passport-callback-signer",
    "passport_callback_signer_supported": "marty-passport-callback-signer-supported",
    "presentation_policy": "marty-presentation-policy",
    "revocation_profile": "marty-revocation-profile",
    "delegated_use": "marty-delegated-use",
    "delegation_approval": "marty-delegation-approval",
    "delegation_commands": "marty-delegation-commands",
    "signing_keys": "marty-signing-keys",
    "trust_profile": "marty-trust-profile",
    "verification": "marty-verification-service",
}
UNROUTED_RUST_BINARIES = {
    "marty-verifier-positive-gate",
    "marty-passport-acceptance-api-key",
    "marty-installer-organization-api-key",
}
PROFILE_RUST_BINARIES = {
    "marty-passport-keyless-edge",
    "marty-passport-tls-bootstrap", "marty-keyless-grpc-bridge",
    "marty-acme-http01",
    "marty-feature-identity-bootstrap",
}
ALL_RUST_BINARIES = (
    set(RUST_SERVICES.values()) | UNROUTED_RUST_BINARIES | PROFILE_RUST_BINARIES
)


def test_shared_service_image_builds_all_rust_binaries_once() -> None:
    dockerfile = (ROOT / "services" / "Dockerfile").read_text(encoding="utf-8")
    build_script = (ROOT / "scripts" / "build-rust-service-binaries.sh").read_text(
        encoding="utf-8"
    )

    export_start = 'if [ "$mode" = primary-export ]; then'
    primary_export, full_build = build_script.split(export_start, 1)[1].split("\nfi\n", 1)
    assert full_build.count('exec cargo build --locked --release "$@"') == 1
    compiled = re.findall(r" --bin (marty-[a-z0-9-]+)", full_build)
    assert len(compiled) == len(ALL_RUST_BINARIES)
    assert set(compiled) == ALL_RUST_BINARIES
    assert primary_export.count('exec cargo build --locked --release "$@"') == 1
    for role in ("primary-libraries", "primary", "approval", "delegated-use", "primary-export"):
        assert dockerfile.splitlines().count(f"    run-public-rust-build build-rust-service-binaries {role}") == 1
    assert "PASSPORT_SELF_SIGNED_TEST" not in dockerfile
    runtime = dockerfile.split("FROM ubuntu:26.04", 1)[1]
    copy_lines = [
        line.removeprefix("COPY --from=rust-service-builder ")
        for line in runtime.splitlines()
        if line.startswith("COPY --from=rust-service-builder ")
    ]
    assert len(copy_lines) == len(ALL_RUST_BINARIES)
    assert set(copy_lines) == {
        f"/build/rust/target/release/{name} /usr/local/bin/{name}"
        for name in ALL_RUST_BINARIES
    }


def test_public_builder_cooks_dependencies_before_copying_all_source() -> None:
    dockerfile = (ROOT / "services/Dockerfile").read_text(encoding="utf-8")
    stages = dict(re.findall(r"^FROM .*? AS (\S+)\n([\s\S]*?)(?=^FROM |\Z)", dockerfile, re.MULTILINE))
    dependencies = stages["rust-service-dependencies"]
    source = stages["rust-service-source"]
    builder = stages["rust-service-builder"]
    acceptance_builder = stages["rust-service-acceptance-builder"].strip().split("\n\n", 1)[0]
    toolchain = (ROOT / "docker/rust-build-base.Dockerfile").read_text(encoding="utf-8")
    assert "FROM ghcr.io/elevenid/marty-ui-oss/rust-build-base@sha256:" in dockerfile
    assert "cargo-chef/releases/download/v0.1.78/" in toolchain
    assert "ADD --checksum=sha256:aec995a83ad3dff3d14b6314e08858b7b73d35ca85a5bcf3d3a9ec07dee35588" in toolchain
    assert (
        "COPY --from=rust-service-planner /build/rust/recipe.json recipe.json"
        in dependencies
    )
    assert "cargo chef cook --locked --release --workspace" in dependencies
    assert "FROM rust-service-dependencies AS rust-service-source" in dockerfile
    assert "COPY rust /build/rust" in source
    assert "FROM rust-service-source AS rust-service-primary-libraries" in dockerfile
    assert "FROM rust-service-primary-libraries AS rust-service-acceptance-builder" in dockerfile
    assert "FROM rust-service-acceptance-builder AS rust-service-builder" in dockerfile
    assert not stages["marty-release-compiler-seed"].strip()
    seed_mounts = (
        "--mount=type=bind,from=marty-release-compiler-seed,source=/,target=/run/marty-release-seed,ro",
        "--mount=type=tmpfs,target=/run/marty-release-sccache",
    )
    for mount in seed_mounts:
        assert stages["rust-service-primary-libraries"].count(mount) == 1
        assert acceptance_builder.count(mount) == 0
        assert stages["rust-service-ci-primary-builder"].count(mount) == 1
        assert stages["rust-service-approval-builder"].count(mount) == 1
        assert stages["rust-service-delegated-use-builder"].count(mount) == 0
        assert dockerfile.count(mount) == 3
    assert "FROM rust-service-primary-libraries AS rust-service-approval-builder" in dockerfile
    assert "FROM rust-service-primary-libraries AS rust-service-delegated-use-builder" in dockerfile
    for role in ("approval", "delegated-use"):
        role_builder = stages[f"rust-service-{role}-builder"]
        command = role_builder[role_builder.index("RUN "):]
        if role == "approval":
            # The signed read-only public seed and ephemeral writes are the
            # only differences from the already-reviewed isolated build.
            command = "\n".join(
                line for line in command.splitlines()
                if not any(mount in line for mount in seed_mounts)
            ) + "\n"
        assert command.replace(f" {role}\n", " primary\n").strip() == acceptance_builder
    assert "RUN " not in builder
    assert set(re.findall(r"/build/rust/target/release/(marty-[a-z-]+)", builder)) == {
        "marty-delegation-approval", "marty-delegation-commands", "marty-delegated-use"
    }
    assert dependencies.count("--mount=type=secret,id=sccache_token") == 1
    acceptance = stages["selfhost-issuance-acceptance"]
    assert "ENV SERVICE_NAME=issuance_native" in acceptance
    assert acceptance.count("COPY --from=") == 2
    assert (
        "COPY --from=oid4vcgo_issuer_builder --chmod=0555 "
        "/out/marty-oid4vcgo-issuer /usr/local/bin/marty-oid4vcgo-issuer"
    ) in acceptance
    assert acceptance.count("/usr/local/bin/marty-issuance-service") == 1
    assert dockerfile.rstrip().endswith("ENV SERVICE_NAME=${SERVICE_NAME}")
    assert (
        'ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"'
        in dockerfile.split("FROM rust-service-base AS rust-service-planner", 1)[0]
    )
    assert "ENV SCCACHE" not in dockerfile
    wrapper = (ROOT / "scripts/ci/run-public-rust-build.sh").read_text(encoding="utf-8")
    assert "export RUSTC_WRAPPER=sccache" in wrapper
    assert "READ_ONLY|READ_WRITE" in wrapper
    assert '"$@"' in wrapper


def test_public_builder_context_keeps_embedded_runtime_inputs_but_not_tests() -> None:
    ignore = (
        (ROOT / "services/Dockerfile.dockerignore")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    for entry in (
        "!rust/**",
        "!proto/**",
        "!contracts/**",
        "!services/auth/assets/**",
        "!services/entrypoint.sh",
        "!scripts/build-rust-service-binaries.sh",
        "!scripts/ci/run-public-rust-build.sh",
        "!scripts/load-secrets-env.sh",
        "rust/services/*/tests",
        "rust/crates/*/tests",
    ):
        assert entry in ignore
    assert "rust/third_party" not in ignore
    assert "contracts/*-oracle.json" not in ignore


def test_public_builder_uses_the_supported_amd64_registry_target() -> None:
    base = (ROOT / "docker/rust-build-base.Dockerfile").read_text(encoding="utf-8")
    registry = (ROOT / "scripts/build-push-registry.sh").read_text(encoding="utf-8")
    assert "FROM ubuntu:26.04@sha256:" in base
    assert "sccache-v0.16.0-x86_64-unknown-linux-musl.tar.gz" in base
    assert 'PLATFORM="${PLATFORM:-linux/amd64}"' in registry
    assert '[[ "$PLATFORM" == "linux/amd64" ]]' in registry
    assert '"services/Dockerfile"' in registry


def test_public_builder_uses_pinned_build_only_mold() -> None:
    dockerfile = (ROOT / "services/Dockerfile").read_text(encoding="utf-8")
    toolchain = (ROOT / "docker/rust-build-base.Dockerfile").read_text(encoding="utf-8")
    builder = dockerfile.split("FROM rust-service-base AS rust-service-planner", 1)[0]
    runtime = dockerfile.split("FROM ubuntu:26.04@sha256:", 1)[1]
    assert "mold-2.41.0-x86_64-linux.tar.gz" in toolchain
    assert "sha256:a3696680d99e692970590a178bc3a33d78d60d1c6dc9db7a11b557b02b751f5d" in toolchain
    assert "ln -s mold /usr/local/bin/ld.mold" in toolchain
    assert 'ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"' in builder
    assert "FROM rust-service-cache AS rust-service-dependencies" in dockerfile
    assert "COPY --from=rust-service-builder" in runtime
    assert "/usr/local/bin/mold" not in runtime


def test_public_build_cache_is_read_only_in_ci_and_written_only_by_main_release() -> (
    None
):
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    cd = yaml.safe_load((ROOT / ".github/workflows/cd.yml").read_text(encoding="utf-8"))
    warm = yaml.safe_load(
        (ROOT / ".github/workflows/warm-ci-caches.yml").read_text(encoding="utf-8")
    )
    ci_steps = ci["jobs"]["test-rust-services"]["steps"]
    public = [
        step
        for step in ci_steps
        if step.get("name") == "Build public selfhost image"
    ]
    assert len(public) == 1
    for step in public:
        config = step["with"]
        assert config["file"] == "services/Dockerfile"
        assert config["target"] == (
            "${{ github.event_name == 'pull_request' && vars.PRIVATE_FORKS_ENABLED == 'true' "
            "&& 'selfhost-issuance-acceptance' || 'rust-service-runtime-full' }}"
        )
        assert config["push"] is False
        assert config["cache-from"] == "${{ vars.PRIVATE_FORKS_ENABLED != 'true' && 'type=gha,scope=marty-ui-public-services' || '' }}"
        assert "cache-to" not in config
        assert config["secret-envs"] == (
            "sccache_token=SCCACHE_GHA_RUNTIME_TOKEN\n"
            "sccache_url=SCCACHE_GHA_CACHE_URL\n"
            "sccache_mode=SCCACHE_GHA_RW_MODE\n"
            "private_forks_read_token=PRIVATE_FORKS_READ_TOKEN\n"
        )
    ci_credential = next(
        step
        for step in ci_steps
        if step.get("name") == "Expose public image compiler cache credentials"
    )
    assert "'SCCACHE_GHA_RW_MODE', 'READ_ONLY'" in ci_credential["with"]["script"]
    release = cd["jobs"]["build-services"]
    release_steps = release["steps"]
    release_credential = next(
        step
        for step in release_steps
        if step.get("name") == "Expose public image compiler cache credentials"
    )
    assert "'SCCACHE_GHA_RW_MODE', 'READ_ONLY'" in release_credential["with"]["script"]
    release_build = next(step for step in release_steps if step.get("id") == "services")
    config = release_build["with"]
    assert config["cache-from"] == "${{ vars.PRIVATE_FORKS_ENABLED != 'true' && 'type=gha,scope=marty-ui-public-services' || '' }}"
    assert "cache-to" not in config
    assert config["sbom"] is True
    assert "target" not in config
    assert config["provenance"] == "mode=max"
    warmer = warm["jobs"]["public-services"]
    assert warmer["if"] == "vars.PRIVATE_FORKS_ENABLED != 'true' && (github.ref == 'refs/heads/main')"
    assert warmer["permissions"] == {"actions": "write", "contents": "read"}
    warm_build = next(
        step
        for step in warmer["steps"]
        if step.get("name") == "Warm public service dependency layers"
    )
    assert warm_build["with"]["target"] == "rust-service-dependencies"
    assert (
        warm_build["with"]["cache-to"]
        == "type=gha,mode=max,scope=marty-ui-public-services,ignore-error=true"
    )
    release_warm = next(
        step
        for step in warmer["steps"]
        if step.get("name") == "Warm public service release-binary compiler outputs"
    )
    assert warmer["steps"].index(warm_build) < warmer["steps"].index(release_warm)
    assert release_warm["uses"] == warm_build["uses"]
    release_config = release_warm["with"]
    assert release_config["file"] == "services/Dockerfile"
    assert release_config["target"] == "rust-service-builder"
    assert release_config["cache-from"] == "type=gha,scope=marty-ui-public-services"
    assert release_config["secret-envs"] == warm_build["with"]["secret-envs"]
    assert release_config["push"] is False
    assert release_config["provenance"] is False
    assert "cache-to" not in release_config


def assert_closed_rust_dispatch(script: str) -> None:
    assert "python" not in script.lower()
    assert "service_runner" not in script
    assert "Unsupported SERVICE_NAME" in script
    assert "exit 64" in script
    assert script.count('if [ "$MODULE_NAME" = ') == len(RUST_SERVICES)
    assert script.count("exec /usr/local/bin/marty-") == len(RUST_SERVICES)
    branches = re.findall(
        r'^if \[ "\$MODULE_NAME" = "([a-z_]+)" \]; then\n(.*?)^fi$',
        script,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert len(branches) == len(RUST_SERVICES)
    assert {name for name, _ in branches} == set(RUST_SERVICES)
    for service_name, body in branches:
        expected = f"exec /usr/local/bin/{RUST_SERVICES[service_name]}"
        if service_name in {"verification", "delegation_approval", "delegation_commands"}:
            expected += ' "$@"'
        assert [
            line.strip()
            for line in body.splitlines()
            if line.strip().startswith("exec ")
        ] == [expected]
    for binary in UNROUTED_RUST_BINARIES:
        assert f"exec /usr/local/bin/{binary}" not in script


def test_container_entrypoint_is_the_exact_closed_rust_allowlist() -> None:
    script = (ROOT / "services" / "entrypoint.sh").read_text(encoding="utf-8")
    assert_closed_rust_dispatch(script)


def test_closed_allowlist_rejects_swapped_dispatch_bodies() -> None:
    script = (ROOT / "services" / "entrypoint.sh").read_text(encoding="utf-8")
    swapped = script.replace("/usr/local/bin/marty-auth", "SYNTHETIC_SWAP")
    swapped = swapped.replace(
        "/usr/local/bin/marty-gateway", "/usr/local/bin/marty-auth"
    )
    swapped = swapped.replace("SYNTHETIC_SWAP", "/usr/local/bin/marty-gateway")
    assert swapped != script
    with pytest.raises(AssertionError):
        assert_closed_rust_dispatch(swapped)


def test_every_allowlisted_binary_is_built_and_copied() -> None:
    dockerfile = (ROOT / "services" / "Dockerfile").read_text(encoding="utf-8")
    build_script = (ROOT / "scripts" / "build-rust-service-binaries.sh").read_text(
        encoding="utf-8"
    )

    for binary in ALL_RUST_BINARIES:
        assert f"--bin {binary}" in build_script
        assert (
            f"/build/rust/target/release/{binary} /usr/local/bin/{binary}" in dockerfile
        )


def test_deleted_python_service_directories_do_not_return() -> None:
    for service_name in RUST_SERVICES:
        service_dir = ROOT / "services" / service_name
        if service_dir.is_dir():
            assert not list(service_dir.rglob("*.py"))


def test_registry_builder_has_no_python_wheel_inputs_for_rust_migrations() -> None:
    script = (ROOT / "scripts" / "build-push-registry.sh").read_text(encoding="utf-8")
    service_args = script.split('"services/Dockerfile"', maxsplit=1)[1].split(
        'done <<< "$catalog_app_services"', maxsplit=1
    )[0]
    migration_args = script.split('"services/Dockerfile.migrations"', maxsplit=1)[
        1
    ].split('"docker/ui.Dockerfile"', maxsplit=1)[0]

    assert "MARTY_RS_URI" not in service_args
    assert "MARTY_COMMON_URI" not in service_args
    for marker in (
        "MARTY_RS_URI",
        "MARTY_RS_DIGEST",
        "MARTY_VERIFICATION_URI",
        "MARTY_VERIFICATION_DIGEST",
        "MARTY_ISO18013_URI",
        "MARTY_ISO18013_DIGEST",
    ):
        assert marker not in migration_args
