import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_local_release_runner_is_backup_and_rehearsal_gated() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")
    native = text("rust/crates/deployment-catalog/src/beta_rehearsal.rs")

    assert 'if ($BetaOrigin -cne "https://beta.elevenidllc.com")' in script
    assert script.index(
        'if ($BetaOrigin -cne "https://beta.elevenidllc.com")'
    ) < script.index("if ($PlanOnly)")
    assert 'source_kind -ne "local-worktree-snapshot"' in script
    assert "promotion_eligible -ne $false" in script
    assert '"--verify-manifest", $sourceManifestPath' in script
    assert "pg_dump -U postgres -Fc -d marty" in script
    assert "applicant_store.json" in script
    assert "redis-dump.rdb" in script
    assert "openbao-data.tar.gz" in script
    assert "elevenid-beta-copy-" in native
    assert "migration-rehearsal.log" in native
    assert "--verify-only" in native
    assert "MARTY_KMS_BOOTSTRAP_ENABLED=true" not in script
    assert script.count("MARTY_KMS_BOOTSTRAP_ENABLED=false") == 1
    assert native.count('("MARTY_KMS_BOOTSTRAP_ENABLED", "false")') == 2
    assert '"REDIS_URL=redis://:${encodedRedisPassword}@redis:6379"' in script
    assert re.search(r'"db-migrate"\s*\)', script)
    assert '"BAO_ADDR=http://openbao:8200"' not in script
    assert "CANVAS_LTI_TOOL_ISSUER_DID" not in script
    assert "CANVAS_LTI_TOOL_PUBLIC_JWKS" not in script
    assert "CANVAS_CREDENTIAL_ISSUER_KEY_REFERENCES" not in script
    assert "CANVAS_SELF_MANAGED_ORIGIN_ALLOWLIST" not in script
    assert "CANVAS_OAUTH_COMPLETION_REDIRECT_URL" not in script
    assert "$rehearsalKmsEnabled" not in script
    assert "$kmsBootstrapEnabled" not in script
    assert '"elevenid-beta-copy-openbao-' in native
    assert '"elevenid-beta-copy-redis-' in native
    assert "rehearse_beta_migrations.py" in script
    assert "Native beta migration rehearsal failed; do not enter live maintenance" in script
    assert script.index("rehearse_beta_migrations.py") < script.index('Write-Step "Enter maintenance window and apply live migration"')
    assert '-Phase "maintenance_quiesced"' in script
    assert "-WritersStopped $true" in script
    assert "supervised-recovery.txt" not in script


def test_local_release_runner_preserves_maintenance_and_provenance_boundaries() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    assert 'Invoke-Checked -FilePath docker -Arguments (@("stop")' in script
    assert "MARTY_MIGRATION_PROFILE=beta" in script
    assert "MARTY_RELEASE_VERSION=$releaseVersion" in script
    assert "MARTY_UI_SHA=$sourceId" in script
    assert "ELEVENID_COMPONENT_REVISIONS_JSON" in script
    assert "component_revisions = $componentRevisions" in script
    assert "Stack lock component commit is invalid" in script
    assert "$componentRevisions.Contains($SourceRepository)" in script
    assert (
        "Stack lock $Name commit must match source manifest repository $SourceRepository"
        in script
    )
    assert 'Get-StackArtifact "marty-core-python" "python" "marty-core"' in script
    assert 'Get-StackArtifact "marty-api-core" "npm" "marty-cli"' in script
    assert 'Get-StackArtifact "marty-blog"' not in script
    assert "MARTY_BLOG_" not in script
    assert 'Get-StackArtifact "marty-credentials-issuance"' not in script
    assert "Get-BetaApplicationImageEvidence -Plan $applicationImagePlan" in script
    assert script.index("$stackLock = Get-Content") < script.index("if ($PlanOnly)")
    assert "Services runtime marker component revision set does not match" in script
    assert "bind_deployed_demo_manifest.py" in script
    assert '"--image-digests-file", $imageDigestsPath' in script
    assert '"image-digests.json"' in script
    assert "function Write-Utf8Text" in script
    assert "[System.Text.UTF8Encoding]::new($false)" in script
    assert "Write-Utf8Text -Path $imageDigestsPath" in script
    assert '"local-deployment-manifest.json") `' in script
    assert 'deployed_demo_manifest = "deployed-demo-manifest.json"' in script
    assert "deployed_demo_manifest_sha256 = Get-FileSha256" in script
    assert '"NGINX_CONFIG=nginx.spa.conf"' in script
    assert '"MARTY_PRODUCTION_PAGES=public"' in script
    assert "marty-ui-release.json" in script
    assert "/.well-known/marty-release" in script
    assert "promotion_eligible = $promotionEligible" in script
    assert "promotion_eligible -ne $false" in script
    assert "release_ready = $false" in script
    assert '"canvas-sync-worker"' not in script
    assert "New-BetaApplicationImagePlan @applicationImageArguments" in script
    assert "$applicationImagePlan | Where-Object { $_.build_eligible }" in script
    assert "CANVAS_ALLOW_PRIVATE_BASE_URLS" not in script
    assert "CANVAS_ALLOW_HTTP_LOCALHOST_BASE_URLS" not in script
    assert '$script:InfrastructureWriterServices = @("keycloak")' in script
    assert "Start-ContainersBestEffort" in script
    assert "if ($LASTEXITCODE -ne 0)" in script
    assert script.count('"--verify-manifest", $sourceManifestPath') == 2
    assert 'Write-Step "Verify public UI image homepage content"' in script
    assert (
        "docker run --rm --entrypoint cat $uiImage /usr/share/nginx/html/index.html"
        in script
    )
    assert '$uiRootText -notmatch "ElevenID"' in script
    assert '$uiRootText -match "Welcome to nginx"' in script
    post_build_verify = script.index(
        'Write-Step "Reverify coordinated source after image builds"'
    )
    final_build = script.index('Write-Step "Build marker-bearing application UI image"')
    ui_content_verify = script.index(
        'Write-Step "Verify public UI image homepage content"'
    )
    maintenance = script.index(
        'Write-Step "Enter maintenance window and apply live migration"'
    )
    assert final_build < ui_content_verify < post_build_verify < maintenance


def test_beta_runner_reconciles_infrastructure_writer_configuration() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    step = 'Write-Step "Recreate infrastructure writers from release configuration"'
    recreate = '@("up", "--detach", "--no-build", "--no-deps", "--force-recreate")'
    assert step in script
    assert recreate in script
    assert "+ $script:InfrastructureWriterServices" in script
    assert "Wait-ForServiceHealth $script:InfrastructureWriterServices" in script
    assert '@("start", $keycloakContainer)' not in script
    assert script.index(step) < script.index(
        'Write-Step "Recreate application containers'
    )


def test_beta_runtime_bind_mounts_survive_release_worktree_removal() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")
    beta_compose_paths = (
        "docker-compose.base.yml",
        "docker-compose.profile.waltid.yml",
        "docker-compose.profile.tunnel.yml",
    )

    for compose_path in beta_compose_paths:
        compose = text(compose_path)
        assert "${MARTY_RUNTIME_CONFIG_ROOT:-.}" in compose
        assert not any(
            line.lstrip().startswith("- ./") for line in compose.splitlines()
        )

    native = text("rust/crates/deployment-catalog/src/beta_runtime_config.rs")
    staged = set(re.findall(r'"([A-Za-z0-9_./-]+)"',
                           native.split("const SOURCES:", 1)[1].split("];", 1)[0]))
    for compose_path in beta_compose_paths:
        for required in re.findall(r'\$\{MARTY_RUNTIME_CONFIG_ROOT:-\.\}/([A-Za-z0-9_./-]+)', text(compose_path)):
            assert (ROOT / required).exists(), f"Missing source runtime input: {required}"
            assert any(required == source or required.startswith(source + "/")
                       or ((ROOT / required).is_dir() and source.startswith(required + "/"))
                       for source in staged), f"Runtime input omitted from durable staging: {required}"

    assert "function Initialize-DurableRuntimeConfig" in deploy
    assert '"--path-format=absolute", "--git-common-dir"' in native
    assert '"tests/artifacts/runtime-config"' in native
    assert '"marty_ui_revision"' in native
    assert "stage_beta_runtime_config.py" in deploy
    assert '"runtime-config-manifest.json"' in native
    assert "$env:MARTY_RUNTIME_CONFIG_ROOT = $script:RuntimeConfigRoot" in deploy
    assert "runtime_config_manifest_sha256 = Get-FileSha256" in deploy
    assert deploy.index('"--verify-manifest", $sourceManifestPath') < deploy.index(
        "Initialize-DurableRuntimeConfig -SourceRevision $sourceId"
    )

    for required_source in (
        "config/keycloak",
        "config/envoy/envoy.yaml",
        "docker/openbao-init.sh",
        "docker/waltid/wallet-api/config",
        "nginx-tunnel.conf.template",
    ):
        assert f'"{required_source}"' in native


def test_keycloak_custom_theme_is_source_pinned_and_mounted_read_only() -> None:
    compose = text("docker-compose.base.yml")
    realm = text("config/keycloak/11id-realm.json")

    assert '"loginTheme": "11id"' in realm
    assert (
        "${MARTY_RUNTIME_CONFIG_ROOT:-.}/config/keycloak/themes:/opt/keycloak/themes:ro"
    ) in compose
    assert (ROOT / "config/keycloak/themes/11id/login/theme.properties").is_file()
    assert (
        ROOT / "config/keycloak/themes/11id/login/resources/css/marty.css"
    ).is_file()


def test_beta_runner_preserves_initialized_openbao_before_live_migrations() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    step = 'Write-Step "Verify preserved beta OpenBao readiness"'
    migration = '"migration-live.log"'

    assert step in script
    assert '-Arguments @("run", "--rm", "--no-deps", "openbao-init")' not in script
    assert "Preserved beta OpenBao is not ready" in script
    step_index = script.index(step)
    assert script.index(migration, step_index) > step_index


def test_release_ui_compose_uses_image_without_source_mounts() -> None:
    compose = text("docker-compose.ui-release.yml")

    assert "MARTY_UI_RELEASE_IMAGE" in compose
    assert "./ui/dist" not in compose
    assert "elevenid-beta-ui" in compose
    assert "${MARTY_NETWORK_NAME:-elevenid-beta-network}" in compose
    assert "container_name:" not in compose


def test_gateway_compose_exposes_complete_component_revision_marker() -> None:
    compose = text("docker-compose.base.yml")
    restore = text("scripts/restore-local-beta-release.ps1")

    assert (
        "ELEVENID_COMPONENT_REVISIONS_JSON: ${ELEVENID_COMPONENT_REVISIONS_JSON:-}"
        in compose
    )
    assert "ELEVENID_COMPONENT_REVISIONS_JSON" in restore


def test_plan_only_exits_before_artifact_writes() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    assert "$PSNativeCommandUseErrorActionPreference = $false" in script
    assert script.count("$LASTEXITCODE -ne 0") >= 9
    assert "function Invoke-DockerLogged" in script
    assert "function Invoke-ComposeLogged" in script
    assert '$ErrorActionPreference = "Continue"' in script
    assert 'throw "$FailureMessage (exit code $nativeExitCode)"' in script
    plan_exit = script.index("if ($PlanOnly)")
    write_start = script.index("New-Item -ItemType Directory", plan_exit)

    assert script.index("exit 0", plan_exit) < write_start


def test_beta_runner_resolves_default_env_paths_after_script_root_is_available() -> (
    None
):
    deploy = text("scripts/deploy-local-beta-release.ps1")
    restore = text("scripts/restore-local-beta-release.ps1")

    for script in (deploy, restore):
        param_block = script.split(")\n\nSet-StrictMode", 1)[0]
        assert "Split-Path -Parent $PSScriptRoot" not in param_block
        assert "[string]::IsNullOrWhiteSpace($TunnelEnvFile)" in script
        assert "[string]::IsNullOrWhiteSpace($GeneratedEnvFile)" in script
        assert '".env.tunnel.beta.local"' in script
        assert '".env.beta.generated.local"' in script


def test_beta_runner_builds_application_images_serially_before_maintenance() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    build_step = script.index('Write-Step "Build marker-bearing application images"')
    loop = script.index(
        "foreach ($entry in @($applicationImagePlan | Where-Object { $_.build_eligible }))",
        build_step,
    )
    invoke = script.index(
        "Invoke-Compose -Arguments ($applicationBuildArguments + @($service))", loop
    )
    ui_build = script.index('Write-Step "Build marker-bearing application UI image"')
    maintenance = script.index(
        'Write-Step "Enter maintenance window and apply live migration"'
    )

    assert build_step < loop < invoke < ui_build < maintenance
    assert "($applicationBuildArguments + $applicationImagePlan)" not in script


def test_service_specific_image_metadata_cannot_fan_out_shared_runtime_layers() -> None:
    dockerfile = text("services/Dockerfile")

    assert dockerfile.count("ARG SERVICE_NAME") == 1
    service_boundary = dockerfile.index("ARG SERVICE_NAME")
    assert (
        dockerfile.index("RUN chmod +x /app/services/entrypoint.sh") < service_boundary
    )
    assert (
        dockerfile.index("ENV SERVICE_NAME=${SERVICE_NAME}", service_boundary)
        > service_boundary
    )

    service_specific_tail = dockerfile[service_boundary:].splitlines()
    filesystem_instructions = ("RUN ", "COPY ", "ADD ")
    assert not any(
        line.startswith(filesystem_instructions) for line in service_specific_tail
    ), "service-specific build arguments must follow every shared filesystem layer"


def test_direct_ui_proxy_uses_canonical_gateway() -> None:
    for config_path in ("ui/nginx.prod.conf", "ui/nginx.dev.conf"):
        config = text(config_path)

        assert "oid4vc-api" not in config
        assert "resolver 127.0.0.11" in config
        assert "set $gateway_upstream gateway:8000;" in config
        assert "proxy_pass http://$gateway_upstream" in config
        assert "proxy_pass http://gateway:8000" not in config


def test_governed_beta_wrapper_preserves_target_and_maintenance_guards() -> None:
    script = text("scripts/deploy-governed-beta-release.ps1")

    assert 'BetaOrigin = "https://beta.elevenidllc.com"' in script
    assert "EnablePortableCanvas" not in script
    assert "CanvasOrigin" not in script
    assert 'PilotOrganizationId = "00000000-0000-0000-0000-000000000001"' in script
    assert "selfhost_production_touched" in script
    assert '"America/Denver", "Mountain Standard Time"' in script
    assert "$denverNow.Hour -lt 2 -or $denverNow.Hour -ge 6" in script
    assert "-not $AllowOutsideMaintenanceWindow" in script
    assert (
        "maintenance_window_override = [bool]$AllowOutsideMaintenanceWindow" in script
    )
    assert "Beta deploy AuditPath must stay under ArtifactDir" in script
    assert "label=com.docker.compose.project=marty-selfhost-prod" in script
    assert 'ConvertFrom-Json -InputObject ($json -join "`n")' in script
    assert "$records = foreach ($container in $containers)" in script
    assert "return @($records | Sort-Object container)" in script
    for field in ("container_id", "image_id", "started_at", "running"):
        assert field in script
    assert "Compare-SelfhostProductionInvariant" in script


def test_official_beta_mode_is_attestation_and_digest_gated() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    assert "[switch]$OfficialStackRelease" in script
    assert "[string]$RecorderRevision" in script
    assert "prepare_official_beta_release.py" in script
    assert "--rust-only 2>&1" in script
    assert '"attestation", "verify"' in script
    assert '"--repo", "ElevenID/marty-ui"' in script
    assert (
        "Official beta deployment requires the published annotated release tag"
        in script
    )
    assert "Recorder revision must match current marty-demo-recorder main" in script
    assert (
        "Recorder revision must match protected marty-demo-recorder main" not in script
    )
    assert (
        "git ls-remote https://github.com/ElevenID/marty-demo-recorder.git refs/heads/main"
        in script
    )
    assert '($remoteRecorder[0] -split "\\s+", 2)[0] -ne $RecorderRevision' in script
    assert (
        "$env:MARTY_SERVICES_IMAGE = [string]$officialPlan.images.services.reference"
        in script
    )
    assert (
        "$migrationImage = [string]$officialPlan.images.migrations.reference" in script
    )
    assert "$uiImage = [string]$officialPlan.images.ui.reference" in script
    assert "ConvertTo-BetaApplicationImageLines -Plan $applicationImagePlan" in script
    assert "Get-BetaApplicationImageEvidence -Plan $applicationImagePlan" in script
    assert "[string]$officialPlan.images.services.digest" in script
    assert "[string]$officialPlan.images.issuance.digest" not in script
    assert "[string]$officialPlan.images.ui.digest" in script
    assert "Official release inputs changed during deployment preparation" in script
    assert "official_stack_manifest = if ($OfficialStackRelease)" in script
    assert "official_stack_manifest_sha256 = if ($OfficialStackRelease)" in script

    first_source_check = script.index(
        'Write-Step "Verify official release source, current recorder revision, and artifact attestation"'
    )
    second_source_check = script.index(
        'Write-Step "Reverify official source and release inputs before maintenance"'
    )
    maintenance = script.index(
        'Write-Step "Enter maintenance window and apply live migration"'
    )
    assert first_source_check < second_source_check < maintenance


def test_official_beta_wrapper_requires_release_bundle_and_recorder_revision() -> None:
    script = text("scripts/deploy-governed-beta-release.ps1")

    assert "[switch]$OfficialStackRelease" in script
    assert "[string]$RecorderRevision" in script
    assert '@("stack-manifest.json", "SHA256SUMS")' in script
    assert "$arguments.OfficialStackRelease = $true" in script
    assert "$arguments.RecorderRevision = $RecorderRevision" in script
    assert "source_kind = $source.source_kind" in script


def test_governed_beta_wrapper_forwards_independent_opt_in_selectors(tmp_path) -> None:
    contract = json.loads(text("contracts/beta-release-wrapper-selectors.json"))
    assert contract["schema"] == "marty.beta-release-wrapper-selectors/v1"
    assert contract["beta_origin"] == "https://beta.elevenidllc.com"
    assert set(contract["selectors"]) == {
        "EnablePassportNative",
        "EnableDidcommAuthcrypt",
    }
    assert all(not selector["default"] for selector in contract["selectors"].values())

    script = text(contract["wrapper"])
    runner = text(contract["runner"])
    for selector in contract["selectors"]:
        assert f"[switch]${selector}" in script
        assert f"-{selector}:${selector}" in script
        assert f"[switch]${selector}" in runner
    assert (
        '& (Join-Path $PSScriptRoot "deploy-local-beta-release.ps1") @deployArguments'
        in script
    )

    powershell = shutil.which("pwsh") or shutil.which("powershell.exe")
    if powershell is None:
        pytest.skip("PowerShell is unavailable")
    function = re.search(r"(?ms)^function New-BetaDeployArguments \{.*?^\}", script)
    assert function is not None
    harness = tmp_path / "beta-wrapper-selectors.ps1"
    harness.write_text(
        function.group()
        + "\n"
        + r"""
$default = New-BetaDeployArguments -ArtifactDir 'C:\synthetic'
$passport = New-BetaDeployArguments -ArtifactDir 'C:\synthetic' -EnablePassportNative
$didcomm = New-BetaDeployArguments -ArtifactDir 'C:\synthetic' -EnableDidcommAuthcrypt
$both = New-BetaDeployArguments -ArtifactDir 'C:\synthetic' -EnablePassportNative -EnableDidcommAuthcrypt
$official = New-BetaDeployArguments -ArtifactDir 'C:\synthetic' -OfficialStackRelease -RecorderRevision ('a' * 40) -TunnelEnvFile 'C:\tunnel.env' -TunnelTokenEnvFile 'C:\private\connector.env' -GeneratedEnvFile 'C:\generated.env'
@{ default=$default; passport=$passport; didcomm=$didcomm; both=$both; official=$official } | ConvertTo-Json -Compress -Depth 4
""",
        encoding="utf-8",
    )
    result = subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-File", str(harness)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    cases = json.loads(result.stdout)
    for name, expected_passport, expected_didcomm in (
        ("default", False, False),
        ("passport", True, False),
        ("didcomm", False, True),
        ("both", True, True),
    ):
        arguments = cases[name]
        assert arguments.get("EnablePassportNative", False) is expected_passport
        assert arguments.get("EnableDidcommAuthcrypt", False) is expected_didcomm
        assert "EnablePortableCanvas" not in arguments
        assert arguments["BetaOrigin"] == contract["beta_origin"]
    assert cases["official"]["OfficialStackRelease"] is True
    assert cases["official"]["RecorderRevision"] == "a" * 40
    assert cases["official"]["TunnelEnvFile"] == r"C:\tunnel.env"
    assert cases["official"]["TunnelTokenEnvFile"] == r"C:\private\connector.env"
    assert cases["official"]["GeneratedEnvFile"] == r"C:\generated.env"


def test_beta_inventory_tolerates_services_added_by_the_release() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    assert "function Get-ComposeContainerId" in script
    assert '"label=com.docker.compose.project=$script:BetaUiProject"' in script
    assert '"ps", "--all", "--quiet", $Service' in script
    assert 'ConvertFrom-Json -InputObject ($json -join "`n")' in script
    assert 'throw "Could not inspect Docker container: $container"' in script


def test_beta_source_matrix_excludes_retired_provider_profiles() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")
    initial = script.split("$script:ComposeFiles = @(", 1)[1].split(")\n", 1)[0]
    assert "canvas" not in initial.lower()



def test_beta_restore_is_explicit_and_project_scoped() -> None:
    script = text("scripts/restore-local-beta-release.ps1")

    assert "-ConfirmBetaRestore is required" in script
    assert "Rust-only beta restore cannot replay a legacy issuance image" in script
    assert script.index("$priorIssuance = @(") < script.index("Start-BetaMutation -ResumePending")
    assert '$project = "elevenid-beta"' in script
    assert "com.docker.compose.project" in script
    assert 'throw "Refusing container outside $project"' in script
    assert 'phase -ne "maintenance_quiesced"' in script
    assert "Assert-BetaStateVolumePlan -Expected $stateVolumes" in script
    assert "type=volume,src=$redisVolumeName,dst=/data" in script
    assert '"elevenid-beta-ui"' in script
    assert "self-host production was not addressed" in script
    assert "Wait-ForServiceHealth" in script
    assert (
        "$gatewayRecord[0].runtime_marker_environment.PSObject.Properties[$name]"
        in script
    )
    assert "Unsupported prior service requires a separately reviewed recovery plan before mutation" in script
    assert "$unsupportedRecovery.Count -ne 0" in script
    assert "$preDeployDocument | ForEach-Object { $_ }" in script
    assert "$preDeploy = @(Get-Content" not in script
    assert 'PSObject.Properties["rollback_environment"]' in script
    assert '"postgresql", "postgresql+asyncpg"' in script
    assert '"GRPC_INSECURE_ALLOWED", "ALLOW_PLAINTEXT_GRPC"' in script


def test_postmutation_failure_keeps_beta_in_maintenance_for_rust_forward_repair() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")
    assert "Start-ContainersBestEffort $maintenanceContainers" in deploy
    assert "if ($maintenanceStarted -and -not $liveMutationStarted)" in deploy
    assert "supervised-recovery.txt" not in deploy
    assert "This local runner cannot resume or restore the mutated state; do not rerun it" in deploy
    assert "reviewed Rust-only forward repair" in deploy


def test_applicant_backup_and_restore_use_the_quiesced_named_volume() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")
    restore = text("scripts/restore-local-beta-release.ps1")
    volume_plan = text("scripts/beta-state-volume-plan.ps1")

    assert 'Assert-BetaStateVolumePlan -Expected $script:StateVolumePlan -SameContainers' in deploy
    assert "type=volume,src=$applicantVolume,dst=/source,readonly" in deploy
    assert "test -s /source/applicant_store.json" in deploy
    assert "Set-BetaApplicantNonrootState -Expected $script:StateVolumePlan" in deploy
    assert "State.Status -cne 'exited'" in volume_plan
    assert "State.ExitCode -ne 0" in volume_plan
    assert 'test "$(sha256sum /data/applicant_store.json | cut -d \' \' -f 1)" = "$EXPECTED_SHA256"' in volume_plan
    assert "chown 10001:10001 /data /data/applicant_store.json" in volume_plan
    assert "${applicant}:/app/data/applicant_store.json" not in deploy

    volume_restore = restore.index('Assert-BetaStateVolumePlan -Expected $stateVolumes')
    service_start = restore.index(
        'Invoke-Checked docker (Get-ComposeArgs (@("up", "--detach"'
    )
    assert volume_restore < service_start
    assert "type=volume,src=$applicantVolumeName,dst=/data" in restore
    assert "test -f /backup/applicant_store.json && test ! -L /backup/applicant_store.json" in restore
    assert "chown 10001:10001 /data /data/applicant_store.json.tmp" in restore
    assert "Set-BetaApplicantNonrootState -Expected @(Get-BetaStateVolumePlan)" in restore
    assert "${applicant}:/app/data/applicant_store.json" not in restore
    helper_digest = (
        "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
    )
    assert helper_digest in deploy
    assert helper_digest in restore


def test_applicant_legacy_group_is_bound_to_the_stopped_image() -> None:
    plan = text("scripts/beta-state-volume-plan.ps1")
    restore = text("scripts/restore-local-beta-release.ps1")

    assert "Get-BetaApplicantImageStateOwner -Expected $Expected" in plan
    assert "Get-BetaApplicantImageStateOwner -Expected $stateVolumes" in restore
    assert "-HistoricalImageId $priorApplicant[0].image_id" in restore
    assert "$priorApplicant[0].container_id -cne $savedApplicantVolume[0].container_id" in restore
    assert "$container[0].State.Status -cne 'exited'" in plan
    assert "$images[0].Id -cne $imageId" in plan
    assert "$null -ne $images[0].Config.Volumes -and" in plan
    assert "--rm --pull never --network none --read-only --user 0" in plan
    assert "--cap-drop ALL --security-opt no-new-privileges --pids-limit 16" in plan
    assert "--memory 128m --memory-swap 128m --cpus 0.5" in plan
    assert "--entrypoint /usr/bin/timeout $imageId 10 /usr/bin/stat -c '%u:%g:%a' /app/data" in plan
    assert "^10001:([1-9][0-9]*):700$" in plan
    for source in (plan, restore):
        assert '0:0|10001:10001|"$LEGACY_OWNER"' in source
        assert '0:0|10001:10001) ;;' not in source
        assert 'LEGACY_OWNER=$' in source


def test_beta_inventory_records_only_non_secret_rollback_connection_metadata() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")

    assert "rollback_environment = $rollbackEnvironment" in deploy
    assert '$rollbackEnvironment["DATABASE_DRIVER"] = $Matches[1]' in deploy
    assert "rollbackEnvironment[$parts[0]] = $parts[1]" in deploy
    assert 'rollbackEnvironment["DATABASE_URL"]' not in deploy


def test_beta_compose_uses_the_generated_database_password_without_source_overlays() -> (
    None
):
    base = text("docker-compose.base.yml")
    tunnel = text("docker-compose.profile.tunnel.yml")

    assert "postgresql+asyncpg://marty:marty_dev_password" not in base
    assert base.count(
        "postgresql+asyncpg://marty:${MARTY_DB_PASSWORD:-marty_dev_password}"
    ) == 11
    services = yaml.safe_load(base)["services"]
    sync_url = (
        "postgresql://marty:${MARTY_DB_PASSWORD:-marty_dev_password}"
        "@postgres:5432/marty"
    )
    assert services["issuance"]["environment"]["DATABASE_URL"] == sync_url
    assert services["issuance-migrations"]["environment"]["DATABASE_URL"] == sync_url
    assert "./services/gateway/routes/signing_keys.py" not in tunnel


def test_beta_runner_targets_only_the_beta_projects_and_rust_services() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")
    restore = text("scripts/restore-local-beta-release.ps1")
    beta = text("docker-compose.beta.yml")
    base = text("docker-compose.base.yml")

    assert '$script:BetaProject = "elevenid-beta"' in deploy
    assert '$script:BetaUiProject = "elevenid-beta-ui"' in deploy
    assert '$script:BetaNetwork = "elevenid-beta-network"' in deploy
    assert "docker-compose.beta.yml" in deploy
    assert "event-stream-rust.yml" not in deploy
    assert "event-stream-rust.yml" not in restore
    assert "dockerfile: rust/services/event-stream/Dockerfile" not in base
    assert "EVENT_STREAM_SERVICE_PORT=8015" in base
    assert "revocation-profile-rust.yml" not in deploy
    assert "revocation-profile-rust.yml" not in restore
    application_services = deploy.split("$script:ApplicationServices = @(", 1)[1].split(
        ")", 1
    )[0]
    for rust_service in (
        "event-stream",
        "notification",
        "revocation-profile",
        "signing-keys",
    ):
        assert f'"{rust_service}"' in application_services
    assert "SERVICE_NAME: signing-keys" in base
    assert "ENVIRONMENT: beta" in beta
    assert "GRPC_SERVICE_TOKEN:?GRPC_SERVICE_TOKEN must be set" in beta
    assert "GRPC_SERVICE_TOKEN:-dev-grpc-service-token-change-before-production" in base
    assert "PUBLIC_DOMAIN:?PUBLIC_DOMAIN must be set for beta" in beta
    assert_beta_service_authentication(
        yaml.safe_load(beta),
        yaml.safe_load(text("docker-compose.service.issuance-native.yml")),
    )
    assert "[string]$TunnelEnvFile" in deploy
    assert "[string]$GeneratedEnvFile" in deploy
    assert 'mip_version -ne "0.5.0"' in deploy
    assert 'mip_version = "0.5.0"' in deploy
    assert "name: elevenid-beta" in beta
    assert "name: elevenid-beta-network" in beta
    assert "container_name:" not in base
    assert "${MARTY_NETWORK_NAME:-marty-infra-network}" in base
    assert "MARTY_ISSUANCE_IMAGE" not in restore
    assert '$env:MARTY_SERVICES_IMAGE = [string]$priorBureau[0].image_id' in restore
    assert "com.docker.compose.service=docs" in restore
    assert 'Find-ServiceContainer "issuance-native"' in restore

    deployed = deploy.split("$script:ApplicationServices = @(", 1)[1].split(")", 1)[0]
    restored = restore.split("$applicationServices = @(", 1)[1].split(")", 1)[0]
    assert set(re.findall(r'"([a-z0-9-]+)"', restored)) == set(
        re.findall(r'"([a-z0-9-]+)"', deployed)
    )


def test_passport_bureau_is_optional_but_included_in_beta_recovery() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")
    restore = text("scripts/restore-local-beta-release.ps1")
    assert '$script:SelectedApplicationServices += "passport-beta-bureau"' in deploy
    assert '$script:SelectedApplicationServices += "passport-callback-signer"' in deploy
    assert '$applicationServices += "passport-beta-bureau"' in restore
    assert '$applicationServices += "passport-callback-signer"' in restore
    assert (
        '$composeFiles += Join-Path $repoRoot "docker-compose.profile.passport-native-beta.yml"'
        in restore
    )
    assert "com.docker.compose.service=passport-beta-bureau" in restore
    assert "com.docker.compose.service=passport-callback-signer" in restore
    assert 'Invoke-Checked docker @("stop", $currentBureau)' in restore
    assert 'Invoke-Checked docker @("rm", $currentBureau)' in restore
    assert 'Invoke-Checked docker @("stop", $currentSigner)' in restore
    assert 'Invoke-Checked docker @("rm", $currentSigner)' in restore
    assert "Assert-BetaCallbackSignerNetwork -AttachOpenBao" in deploy
    assert deploy.index(
        "Assert-BetaCallbackSignerNetwork -AttachOpenBao"
    ) < deploy.index(
        'Invoke-Compose -Arguments (@("up", "--detach", "--no-build", "--no-deps", "--force-recreate") + $remainingServices)'
    )
    assert restore.count("Assert-RestoredPassportCallbackNetwork") == 3
    for script in (deploy, restore):
        assert '"openbao" -notin @($openbaoEndpoint.Value.Aliases)' in script
    assert (
        deploy.index(
            'Invoke-Checked -FilePath docker -Arguments (@("stop") + $maintenanceContainers)'
        )
        < deploy.index("Assert-NoInFlightPassportJobs\n")
        < deploy.index('Write-Step "Capture quiesced maintenance snapshot"')
    )
    assert "WHERE status NOT IN ('ACTIVE', 'FAILED', 'CANCELLED')" in deploy
    assert 'if ($existingPassportServices["passport-beta-bureau"] -gt 0 -and' in deploy
    assert '$existingPassportServices["passport-callback-signer"] -eq 0)' in deploy
    assert "this release cannot restore that legacy passport snapshot" in deploy
    assert deploy.index(
        "this release cannot restore that legacy passport snapshot"
    ) < deploy.index('Invoke-Checked -FilePath docker -Arguments @("pull",')
    assert "$priorSigner.Count -ne $priorBureau.Count" in restore
    assert (
        "Beta passport callback recovery records must contain both bureau and signer"
        in restore
    )
    assert '"passport-callback-network-before.json"' in deploy
    assert '"passport-callback-network-before.json"' in restore
    assert (
        "schema_version = 1\n        exists = $matchingNetworks.Count -eq 1" in deploy
    )
    assert "$callbackNetworkBefore.id = [string]$network[0].Id" in deploy
    assert (
        "$callbackNetworkBefore.members = @($network[0].Containers.PSObject.Properties.Name)"
        in deploy
    )
    assert "Unexpected member blocks beta callback network restore" in restore
    assert "function Restore-PriorPassportCallbackNetwork" in restore
    assert restore.index(
        'Invoke-Checked docker @("rm", $currentSigner)'
    ) < restore.index("Restore-PriorPassportCallbackNetwork\n")
    assert (
        'Invoke-Checked docker @("network", "disconnect", $name, $openbaoId)' in restore
    )
    assert 'Invoke-Checked docker @("network", "rm", [string]$network[0].Id)' in restore
    assert "$network[0].Labels.'com.docker.compose.project' -ne $project" in restore


def assert_beta_service_authentication(beta, shared):
    expected = {
        "gateway",
        "auth",
        "organization",
        "credential-template",
        "trust-profile",
        "applicant",
        "notification",
        "compliance-profile",
        "presentation-policy",
        "deployment-profile",
        "flow",
        "revocation-profile",
        "device-registration",
        "event-stream",
        "issuance",
        "verification",
        "issuance-native",
    }
    token = (
        "${GRPC_SERVICE_TOKEN:?GRPC_SERVICE_TOKEN must be set for beta Rust services}"
    )
    assert beta["services"]["issuance-native"]["extends"] == {
        "file": "docker-compose.service.issuance-native.yml",
        "service": "issuance-native",
    }
    owners = {
        name: service.get("environment", {})["GRPC_SERVICE_TOKEN"]
        for name, service in beta["services"].items()
        if "GRPC_SERVICE_TOKEN" in service.get("environment", {})
    }
    assert "issuance-native" not in owners
    owners["issuance-native"] = shared["services"]["issuance-native"][
        "environment"
    ].get("GRPC_SERVICE_TOKEN")
    assert set(owners) == expected
    assert all(value == token for value in owners.values())


@pytest.mark.parametrize("mutation", ["missing", "default", "disconnected"])
def test_beta_native_authentication_rejects_weakened_shared_owner(mutation):
    beta = yaml.safe_load(text("docker-compose.beta.yml"))
    shared = yaml.safe_load(text("docker-compose.service.issuance-native.yml"))
    environment = shared["services"]["issuance-native"]["environment"]
    if mutation == "missing":
        environment.pop("GRPC_SERVICE_TOKEN")
    elif mutation == "default":
        environment["GRPC_SERVICE_TOKEN"] = "${GRPC_SERVICE_TOKEN:-dev-token}"
    else:
        beta["services"]["issuance-native"]["extends"]["service"] = "issuance"
    with pytest.raises(AssertionError):
        assert_beta_service_authentication(beta, shared)


def test_beta_rust_cutover_requires_a_persistent_shared_service_token() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")
    initializer = text("scripts/ensure-beta-grpc-service-token.ps1")

    assert (
        'Get-DotEnvValue -Path $GeneratedEnvFile -Name "GRPC_SERVICE_TOKEN"' in deploy
    )
    assert "GRPC_SERVICE_TOKEN must be a non-placeholder value" in deploy
    assert "RandomNumberGenerator" in initializer
    assert "its value was not displayed" in initializer


def test_beta_flow_cutover_requires_distinct_workload_identity() -> None:
    deploy = text("scripts/deploy-local-beta-release.ps1")
    initializer = text("scripts/ensure-beta-workload-identity.ps1")
    beta = text("docker-compose.beta.yml")

    assert '"FLOW_APPLICATION_EVENT_HMAC_KEY"' in deploy
    assert '"FLOW_WEBHOOK_SECRET"' in deploy
    assert 'Invoke-Checked -FilePath openssl -Arguments @("verify"' in deploy
    assert "spiffe://marty.internal/service/auth" in deploy
    assert "spiffe://marty.internal/service/flow" in deploy
    assert "the private signer remains in KMS" in initializer
    assert 'SIGNING_KEYS_WORKLOAD_SERVER_KEY_FILE' in initializer
    assert '"SIGNING_KEYS_TLS_KMS_TOKEN_FILE"' in initializer
    assert '"${role}_TLS_KMS_KEY_VERSION"' in initializer
    assert '"SIGNING_KEYS_TLS_KMS_TOKEN_FILE"' in deploy
    assert "Beta workload TLS private-key files are retired" in deploy
    assert "openssl genpkey" not in initializer
    assert '"ENVOY_ISSUANCE_CLIENT_CERT_FILE"' in deploy
    assert '"ENVOY_ISSUANCE_TLS_KMS_TOKEN_FILE"' in deploy
    assert '"ENVOY_ISSUANCE"' in initializer
    assert "spiffe://marty.internal/service/envoy-issuance-bridge" in initializer
    assert (
        "GRPC_WORKLOAD_TLS_SERVER_CERT: /run/secrets/flow_workload_server_cert" in beta
    )
    assert (
        "GRPC_WORKLOAD_TLS_CLIENT_CERT: /run/secrets/auth_workload_client_cert" in beta
    )
    assert "applicant_workload_client_key" not in beta
    assert "GRPC_WORKLOAD_TLS_SERVER_CERT: /run/secrets/pp_workload_server_cert" in beta
    assert "GRPC_WORKLOAD_TLS_SERVER_KEY: /run/secrets/pp_workload_server_key" not in beta
    assert "pp_workload_server_key" not in beta
    assert "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE: /run/secrets/pp_tls_kms_token" in beta
    assert 'PP_WORKLOAD_SERVER_KEY_FILE' in initializer
    assert "GRPC_WORKLOAD_TLS_CLIENT_KEY: /run/secrets/auth_workload_client_key" not in beta
    assert "GRPC_WORKLOAD_TLS_CLIENT_KMS_TOKEN_FILE: /run/secrets/auth_tls_kms_token" in beta
    assert 'AUTH_WORKLOAD_CLIENT_KEY_FILE' in initializer
    assert "GRPC_WORKLOAD_TLS_CLIENT_KEY: /run/secrets/verification_workload_client_key" not in beta
    assert "GRPC_WORKLOAD_TLS_KMS_TOKEN_FILE: /run/secrets/verification_tls_kms_token" in beta
    assert 'VERIFICATION_WORKLOAD_CLIENT_KEY_FILE' in initializer
    assert 'DEPLOYMENT_PROFILE_WORKLOAD_CLIENT_KEY_FILE' in initializer
    assert 'COMPLIANCE_PROFILE_WORKLOAD_CLIENT_KEY_FILE' in initializer
    assert "spiffe://marty.internal/service/verification" in deploy
    assert "GRPC_WORKLOAD_TLS_CLIENT_KEY: /run/secrets/flow_workload_client_key" not in beta
    assert "GRPC_WORKLOAD_TLS_SERVER_KEY: /run/secrets/flow_workload_server_key" not in beta
    assert "GRPC_WORKLOAD_TLS_CLIENT_KMS_TOKEN_FILE: /run/secrets/flow_client_tls_kms_token" in beta
    assert "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE: /run/secrets/flow_server_tls_kms_token" in beta
    assert "spiffe://marty.internal/service/flow" in deploy
    assert 'Flow server certificate must contain the flow DNS SAN' in deploy
    assert 'FLOW_WORKLOAD_CLIENT_KEY_FILE' in initializer
    assert 'FLOW_WORKLOAD_SERVER_KEY_FILE' in initializer


def test_beta_identity_helper_rejects_retired_signing_keys_file() -> None:
    shell = shutil.which("powershell")
    if shell is None:
        pytest.skip("PowerShell is unavailable")
    with tempfile.TemporaryDirectory(dir=ROOT) as directory:
        fixture = Path(directory) / "beta.env"
        fixture.write_text(
            "SIGNING_KEYS_WORKLOAD_SERVER_KEY_FILE=retired.pem\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [
                shell,
                "-NoProfile",
                "-File",
                str(ROOT / "scripts/ensure-beta-workload-identity.ps1"),
                "-GeneratedEnvFile",
                str(fixture),
                "-OutputDirectory",
                directory,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode != 0
        assert "SIGNING_KEYS_WORKLOAD_SERVER_KEY_FILE is retired" in (
            result.stdout + result.stderr
        )


def test_beta_runner_uses_immutable_images_without_python_migration_inputs() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    assert "MARTY_COMMON_URI" not in script
    assert "MARTY_COMMON_DIGEST" not in script
    assert "MARTY_RS_URI" not in script
    assert "MARTY_VERIFICATION_URI" not in script
    assert "MARTY_ISO18013_URI" not in script
    assert "marty-migration-bootstrap" in text("rust/crates/deployment-catalog/src/beta_rehearsal.rs")
    assert "MARTY_ISSUANCE_IMAGE" not in script
    assert '$env:MARTY_SERVICES_IMAGE = [string]$officialPlan.images.services.reference' in script
    assert "com.docker.compose.service=docs" in script
    assert "Existing beta docs image is not immutable" in script


def test_beta_runner_authenticates_backups_and_uses_the_packaged_migration_path() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")
    native = text("rust/crates/deployment-catalog/src/beta_rehearsal.rs")
    assert 'Get-DotEnvValue -Path $GeneratedEnvFile -Name "REDIS_PASSWORD"' in script
    assert "$encodedRedisPassword = [Uri]::EscapeDataString($redisPassword)" in script
    assert 'docker exec --env "REDISCLI_AUTH=$RedisPassword" $redis redis-cli SAVE' in script
    assert 'throw "Authenticated beta Redis snapshot failed"' in script
    assert 'request.env("REDISCLI_AUTH", &redis_password)' in native
    assert 'redis://:{redis_password}@{redis}:6379' in native
    assert '"REDIS_URL=redis://:${encodedRedisPassword}@redis:6379"' in script
    assert script.count("-RedisPassword $redisPassword") == 2
    assert '"/usr/local/bin/marty-migration-bootstrap"' in native
    assert '"--verify-only"' in native
    assert '"/app/run_all_migrations.py"' not in script + native
    assert script.count('"issuance-migrations"') == 2
    for log in ("issuance-migration-rehearsal.log", "issuance-migration-rehearsal-verify.log"):
        assert log in native
    for log in ("issuance-migration-live.log", "issuance-migration-live-verify.log"):
        assert log in script
    assert script.index('Write-Step "Build marker-bearing application images"') < script.index("rehearse_beta_migrations.py") < script.index('Write-Step "Enter maintenance window and apply live migration"')
    assert script.index("migration-live.log") < script.index("issuance-migration-live.log")


def test_beta_runner_always_isolates_required_openbao_migration_state() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")
    native = text("rust/crates/deployment-catalog/src/beta_rehearsal.rs")
    assert 'Get-DotEnvValue -Path $GeneratedEnvFile -Name "BAO_DEV_ROOT_TOKEN"' not in script
    for value in ("BAO_DEV_ROOT_TOKEN_ID", "https://localhost:8200", "/tmp/bao-tls/vault-ca.pem", "-ca-cert=/tmp/bao-tls/vault-ca.pem", "container:{bao}", "/bao-public-ca/ca.crt", "NOTIFICATION_OPENBAO_TOKEN", "-policy=notification-webhook-service", "-no-default-policy", "-orphan", "-ttl=2h"):
        assert value in native
    assert "bao_request(false)" in native
    assert "migration must not inherit root authority" in native
    assert "$env:BAO_TOKEN = $baoDevRootToken" not in script
    assert '"BAO_ADDR=http://openbao:8200"' not in script + native
    assert '"NOTIFICATION_OPENBAO_TOKEN=$liveNotificationToken"' not in script
    assert '"dev-only-token"' not in script + native


def test_beta_runner_uses_shared_rust_issuance_image_role() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    helper = text("scripts/beta-application-image-plan.ps1")
    assert 'if ($service -eq "issuance") { "issuance_native" }' in helper
    assert "'${MARTY_SERVICES_IMAGE}'" in helper
    assert 'UseRustIssuance' not in script
    assert '"pull", $env:MARTY_ISSUANCE_IMAGE' not in script
    assert 'foreach ($image in @($env:MARTY_SERVICES_IMAGE, $migrationImage, $uiImage, $env:MARTY_KEYCLOAK_KMS_IMAGE))' in script
    assert '"pull", $image' in script
    assert '"    entrypoint: [/usr/local/bin/marty-issuance-service]"' in helper
    assert "$imageRef = [string]$imageEvidence.inspect_reference" in script
    assert '"elevenid-local/issuance:${releaseVersion}"' not in script


def test_issuance_migrations_use_rust_in_both_beta_modes() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")
    native = text("rust/crates/deployment-catalog/src/beta_rehearsal.rs")
    assert 'UseRustIssuance' not in script
    assert 'postgresql://marty:{password}@{pg}:5432/marty' in native
    assert '"postgresql://marty:${martyDbPassword}@postgres:5432/marty"' in script
    assert "manage_migrations.py" not in script + native
    upgrade = script.index('"issuance-migration-live.log"')
    verify = script.index("-Arguments $liveIssuanceVerify", upgrade)
    assert upgrade < verify < script.index('"issuance-migration-live-verify.log"', verify)
    assert '"issuance-migration-rehearsal.log"' in native
    assert '"issuance-migration-rehearsal-verify.log"' in native
    assert script.count('"issuance-migrations")') == 2


def test_beta_runner_proves_the_split_native_issuance_runtime() -> None:
    script = text("scripts/deploy-local-beta-release.ps1")

    assert 'Get-ComposeContainerId -Service "issuance-native"' in script
    assert (
        "Native issuance runtime marker does not match local release provenance"
        in script
    )
    assert '"$BetaOrigin/.well-known/openid-credential-issuer"' in script
    assert '"$BetaOrigin/v1/issuance/nonce"' in script
    assert "Native issuance nonce probe violated the frozen response contract" in script


def test_beta_compose_requires_credential_login_organization_binding() -> None:
    base_compose = text("docker-compose.base.yml")
    beta_compose = text("docker-compose.beta.yml")

    assert "CREDENTIAL_LOGIN_ORGANIZATION_ID:" in base_compose
    assert "CREDENTIAL_LOGIN_APPLICATION_ID: ${CREDENTIAL_LOGIN_APPLICATION_ID-credential-login}" in base_compose
    assert (
        "CREDENTIAL_LOGIN_ORGANIZATION_ID: ${MARTY_ORG_ID:?MARTY_ORG_ID must be set for beta}"
        in beta_compose
    )
    for retired in ("CREDENTIAL_LOGIN_MODE:", "CREDENTIAL_LOGIN_POLICY_ID:",
                    "CREDENTIAL_LOGIN_TRUST_PROFILE_ID:", "CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID:",
                    "CREDENTIAL_LOGIN_ISSUER_DID:", "CREDENTIAL_LOGIN_CREATE_USERS:",
                    "CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER:"):
        assert retired not in base_compose and retired not in beta_compose


@pytest.mark.parametrize("include_stale_blog", [False, True])
@pytest.mark.parametrize("official,wheel_matches,npm_matches,expected", [
    (False, False, True, True),
    (True, False, True, False),
    (False, False, False, False),
    (True, True, True, True),
])
def test_native_local_stack_keeps_used_artifact_and_official_wheel_provenance(
    tmp_path: Path, official: bool, wheel_matches: bool, npm_matches: bool, expected: bool,
    include_stale_blog: bool,
) -> None:
    shell = shutil.which("pwsh") or shutil.which("powershell.exe")
    if not shell:
        pytest.skip("PowerShell required for executable admission check")
    source = text("scripts/deploy-local-beta-release.ps1")
    block = source[source.index("function Get-StackArtifact("):source.index('$backupDir =')]
    current, archived = "3" * 40, "1" * 40
    components = []
    for name in ["marty-core-python", "marty-verification-python", "marty-iso18013-python"]:
        components.append(dict(name=name, commit=current if wheel_matches else archived,
            version="0.2.2", artifacts=[dict(type="python", uri="https://artifact.invalid/wheel.whl", digest="sha256:" + "a" * 64)]))
    components.append(dict(name="marty-api-core", commit=current if npm_matches else archived,
        version="0.2.2", artifacts=[dict(type="npm", uri="https://artifact.invalid/package.tgz", digest="sha256:" + "b" * 64)]))
    if include_stale_blog:
        components.append(dict(name="marty-blog", commit=archived, version="0.2.2", artifacts=[]))
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps(dict(official=official, stack=dict(components=components),
        revisions={name: current for name in ["marty-core", "marty-cli", "marty-blog"]})))
    script = tmp_path / "admit.ps1"
    script.write_text('''param([string]$Fixture)
$ErrorActionPreference = "Stop"
$data = Get-Content -LiteralPath $Fixture -Raw | ConvertFrom-Json
$stackLock = $data.stack
$OfficialStackRelease = [bool]$data.official
$componentRevisions = [ordered]@{}
foreach ($property in $data.revisions.PSObject.Properties) { $componentRevisions[$property.Name] = $property.Value }
$martyRs = $null
try {
''' + block + '\n@{ wheelLoaded = ($null -ne $martyRs); apiCommit = $martyApiCore.Commit } | ConvertTo-Json -Compress\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\n', encoding="utf8")
    result = subprocess.run([shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "-Fixture", str(fixture)],
        capture_output=True, text=True, timeout=20)
    if expected:
        assert result.returncode == 0, result.stderr
        observed = json.loads(result.stdout)
        assert observed == dict(wheelLoaded=official, apiCommit=current)
    else:
        assert result.returncode != 0
        assert "commit must match source manifest repository" in result.stderr


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5 native-output codepage contract")
def test_native_runtime_staging_preserves_unicode_paths_through_windows_powershell(tmp_path):
    import base64
    import sys
    shell = shutil.which("powershell.exe")
    assert shell
    directory = tmp_path / "caf\u00e9-\u6771\u4eac"
    directory.mkdir()
    manifest = directory / "runtime-config-manifest.json"
    manifest.write_text("{}")
    driver = tmp_path / "native_adapter_driver.py"
    driver.write_text(
        "import json, runpy, sys\n"
        f"sys.path.insert(0, {str(ROOT / 'scripts')!r})\n"
        f"scope=runpy.run_path({str(ROOT / 'scripts/stage_beta_runtime_config.py')!r})\n"
        f"value={{'root':{str(directory)!r},'manifest':{str(manifest)!r}}}\n"
        "scope['main'].__globals__['operator_bytes']=lambda *a,**k: json.dumps(value,ensure_ascii=False).encode('utf-8')\n"
        "sys.argv=['stage_beta_runtime_config.py','--source-revision','a'*40]\n"
        "scope['main']()\n", encoding="utf-8")
    source = text("scripts/deploy-local-beta-release.ps1")
    function = re.search(r"^function Initialize-DurableRuntimeConfig\(.*?^\}", source, re.M | re.S).group()
    def quote(value):
        return "'" + str(value).replace("'", "''") + "'"
    script = tmp_path / "unicode-contract.ps1"
    script.write_text(
        "$ErrorActionPreference='Stop'\n[Console]::OutputEncoding=[Text.Encoding]::GetEncoding(437)\n"
        f"$script:RepoRoot={quote(ROOT)}\n"
        f"function python {{ & {quote(sys.executable)} {quote(driver)} }}\n"
        + function + "\nInitialize-DurableRuntimeConfig -SourceRevision ('a'*40)\n"
        + "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script:RuntimeConfigRoot))\n",
        encoding="utf-8-sig")
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-File", str(script)],
                            text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert Path(base64.b64decode(result.stdout.strip()).decode("utf-8")) == directory


@pytest.mark.parametrize("service,running,refused", [
    ("gateway", True, False), ("issuance-native", True, False),
    ("canvas-sync-worker", True, True), ("unknown-worker", True, True),
    ("unknown-worker", False, False),
])
def test_restore_refuses_unsupported_running_roles_before_mutation(tmp_path, service, running, refused):
    powershell = shutil.which("pwsh") or shutil.which("powershell.exe")
    if powershell is None:
        pytest.skip("PowerShell is unavailable")
    script = text("scripts/restore-local-beta-release.ps1")
    roles = "$applicationServices = @(" + script.split("$applicationServices = @(", 1)[1].split("\n)", 1)[0] + "\n)"
    gate = script.split("$supportedRecoveryServices =", 1)[1].split("foreach ($record in $preDeploy)", 1)[0]
    harness = tmp_path / "recovery-role-gate.ps1"
    harness.write_text(
        roles + "\n$preDeploy = @(@{service='" + service + "';running=$" + str(running).lower() + "})\n"
        + "try { $supportedRecoveryServices =" + gate + "\n@{refused=$false} | ConvertTo-Json -Compress }"
        + " catch { @{refused=$true} | ConvertTo-Json -Compress }\n", encoding="utf-8",
    )
    result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-File", str(harness)],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["refused"] is refused
