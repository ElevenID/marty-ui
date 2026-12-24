#!/usr/bin/env bash
# Reviewed ownership and exact test-only proofs; no API pagination/truncation.
set -euo pipefail

all=false
ui=false
ui_source_only=false
website=false
# Reserved false-only field in the v1 plan; marketing has a separate repository.
website_only=false
entrypoint_docs_only=false
python=false
rust=false
rust_runtime=false
service_packages_only=false
acme_fixture_only=false
rust_matrix='["contracts","flow","selfhost"]'
openbao=false
helm_chart=false
# Reserved false-only field in the v1 plan; the provider harness is retired.
rollback_test_only=false
didcomm_release_test_only=false
k8s_policy_test_only=false
release_policy_test_only=false
release=false
verification=false
security=false

# Observation only. Neither this result nor a missing diff may
# narrow the mandatory merge-group matrix. This broad candidate
# closure precedes any future historical-oracle tier decision.
report_historical_input_shadow() {
  local event="$1" diff_status="$2"
  shift 2
  local candidate=unknown path
  if [[ "$diff_status" == proved ]]; then
    candidate=false
    for path in "$@"; do
      case "$path" in
        scripts/*|contracts/*|rust/services/issuance/migrations/*|rust/services/issuance/tests/support/*|rust/crates/flow-acceptance/tests/*|.github/workflows/ci.yml)
          candidate=true
          ;;
      esac
    done
  fi
  printf 'MARTY_CI_HISTORICAL_INPUT_SHADOW_V1 {"event":"%s","diff":"%s","path_count":%s,"candidate":"%s","authority":"shadow-only"}\n' \
    "$event" "$diff_status" "$#" "$candidate" >&2
}

# Fail closed before selecting work: the tested tree and event identities must
# be exact, and a comparison event must have an authenticated complete diff.
python3 scripts/ci/affected_components.py identity
[[ "$(git rev-parse --verify HEAD)" == "$SOURCE_SHA" ]]
changed_files=()
if [[ "$EVENT_NAME" == pull_request || "$EVENT_NAME" == merge_group ]]; then
  git fetch --no-tags --depth=1 origin "$BASE_SHA"
  changed_paths_file="$RUNNER_TEMP/ci-changed-paths"
  git diff --name-only -z --no-renames "$BASE_SHA" HEAD > "$changed_paths_file"
  mapfile -d '' -t changed_files < "$changed_paths_file"
  report_historical_input_shadow "$EVENT_NAME" proved "${changed_files[@]}"
fi

if [[ "$EVENT_NAME" != pull_request ]]; then
  all=true
else
  # Only narrow a proven merge of ordinary edits with directly runnable tests.
  # Additions, removals, mode changes and unpaired modules retain full UI coverage.
  if (( ${#changed_files[@]} > 0 )) &&
     [[ "$(git rev-list --parents -n 1 HEAD)" == "$SOURCE_SHA $BASE_SHA $HEAD_SHA" ]]; then
    ui_source_only=true
    for path in "${changed_files[@]}"; do
      if [[ ! "$path" =~ ^ui/src/([a-zA-Z0-9_-]+/)*[a-zA-Z0-9_.-]+\.[jt]sx?$ ||
            "$path" == *.d.ts ||
            "$(git ls-tree "$BASE_SHA" -- "$path")" != '100644 blob '* ||
            "$(git ls-tree HEAD -- "$path")" != '100644 blob '* ]]; then
        ui_source_only=false
        break
      fi
      if [[ "$path" =~ \.(test|spec)\.tsx?$ ]]; then
        continue
      fi
      paired=false
      for suffix in test.ts test.tsx spec.ts spec.tsx; do
        candidate="${path%.*}.$suffix"
        if [[ -f "$candidate" && ! -L "$candidate" ]]; then
          paired=true
          break
        fi
      done
      if [[ "$paired" != true ]]; then
        ui_source_only=false
        break
      fi
    done
  fi

  # Applicant consumes Event Stream. Test both packages together; the other
  # scoped services have no production reverse dependency outside their group.
  # Protected plans still run all acceptance suites. Unknown history and
  # structural edits stay broad.
  if (( ${#changed_files[@]} > 0 )) &&
     [[ "$(git rev-list --parents -n 1 HEAD)" == "$SOURCE_SHA $BASE_SHA $HEAD_SHA" ]]; then
    service_packages_only=true
    declare -A service_groups=()
    for path in "${changed_files[@]}"; do
      if [[ ! "$path" =~ ^rust/services/(applicant|event-stream|notification|revocation-profile|device-registration|compliance-profile)/(src|tests)/[a-zA-Z0-9_]+\.rs$ ||
            "$(git ls-tree "$BASE_SHA" -- "$path")" != '100644 blob '* ||
            "$(git ls-tree HEAD -- "$path")" != '100644 blob '* ]]; then
        service_packages_only=false
        break
      fi
      case "$path" in
        rust/services/applicant/*|rust/services/event-stream/*) group=applicant-stream ;;
        rust/services/notification/*) group=notification ;;
        rust/services/revocation-profile/*) group=revocation-profile ;;
        rust/services/device-registration/*) group=device-registration ;;
        rust/services/compliance-profile/*) group=compliance-profile ;;
        *) service_packages_only=false; break ;;
      esac
      service_groups["$group"]=1
    done
    # Every selected group must independently retain its closed reverse graph.
    # A missing or invalid lock, or a new production consumer, stays broad.
    if [[ "$service_packages_only" == true ]]; then
      mapfile -t service_group_list < <(printf '%s\n' "${!service_groups[@]}" | LC_ALL=C sort)
      for service_group in "${service_group_list[@]}"; do
        if ! python3 scripts/ci/affected_components.py service-package-graph --service-group "$service_group"; then
          service_packages_only=false
          break
        fi
      done
    fi
  fi

  # The interop workflow exercises these files against OpenBao and Gateway.
  # Neither image recipe copies the Go pilot or the worker's test source.
  interop_only=false
  if [[ "${OID4VCGO_INTEROP:-}" == true && ${#changed_files[@]} -gt 0 &&
        "$(git rev-list --parents -n 1 HEAD)" == "$SOURCE_SHA $BASE_SHA $HEAD_SHA" ]]; then
    interop_only=true
    for path in "${changed_files[@]}"; do
      case "$path" in
        integrations/oid4vcgo/recipient.go|integrations/oid4vcgo/gateway_test.go|\
        integrations/oid4vcgo/live_test.go|integrations/oid4vcgo/registered_test.go|\
        integrations/oid4vcgo/cmd/issuer/main_test.go)
          if [[ "$(git ls-tree "$BASE_SHA" -- "$path")" == '100644 blob '* &&
                "$(git ls-tree HEAD -- "$path")" == '100644 blob '* ]]; then
            continue
          fi
          ;;
      esac
      interop_only=false
      break
    done
  fi

  # Both root entry points are outside the Windows owner source package.
  # Require regular Markdown files on both sides of the exact PR comparison.
  if (( ${#changed_files[@]} > 0 )); then
    entrypoint_docs_only=true
    for path in "${changed_files[@]}"; do
      case "$path" in
        README.md|CONTRIBUTING.md)
          if [[ "$(git ls-tree "$BASE_SHA" -- "$path")" == '100644 blob '* &&
                "$(git ls-tree HEAD -- "$path")" == '100644 blob '* ]]; then
            continue
          fi
          ;;
      esac
      entrypoint_docs_only=false
      break
    done
  fi
  # These exact DIDComm policy tests are collected by root release
  # pytest, not by a service or image. Only one regular test source
  # may narrow a PR; moves, deletion, mixed changes and untrusted
  # checkout entries retain the complete plan.
  if [[ "$EVENT_NAME" == pull_request &&
        ${#changed_files[@]} -eq 1 ]]; then
    case "${changed_files[0]}" in
      tests/test_didcomm_native_consumer_ownership.py)
        if [[ -f "${changed_files[0]}" && ! -L "${changed_files[0]}" ]]; then
          didcomm_release_test_only=true
        fi
        ;;
    esac
  fi
  # These six exact policy-test leaves have one root-pytest owner.
  # Only a nonempty PR of regular, unique files may use its bounded
  # source suite; manifests, scripts and protected heads stay full.
  if [[ "$EVENT_NAME" == pull_request &&
        ${#changed_files[@]} -gt 0 ]]; then
    k8s_policy_test_only=true
    seen_k8s_policy_paths=()
    for path in "${changed_files[@]}"; do
      case "$path" in
        tests/test_issuance_consumer_bindings.py|tests/test_kubernetes_app_service_coverage.py|tests/test_check_kubernetes_services_release.py|tests/test_kubernetes_token_hmac_secret.py|tests/test_passport_supported_k8s_deployment.py|tests/test_passport_supported_consumer_routing.py) ;;
        *) k8s_policy_test_only=false; break ;;
      esac
      if [[ ! -f "$path" || -L "$path" ]]; then
        k8s_policy_test_only=false
        break
      fi
      for previous in "${seen_k8s_policy_paths[@]}"; do
        if [[ "$path" == "$previous" ]]; then
          k8s_policy_test_only=false
          break
        fi
      done
      seen_k8s_policy_paths+=("$path")
    done
  fi
  # The release-policy tests use checked-in data and synthetic processes.
  # Keep the full suite for input changes and for every protected candidate.
  if (( ${#changed_files[@]} > 0 )); then
    release_policy_test_only=true
    for path in "${changed_files[@]}"; do
      case "$path" in
        tests/test_ci_workflow_performance.py|tests/test_oss_boundary.py|tests/test_passport_supported_infra_images.py|tests/test_public_protocol_documentation.py|tests/test_rust_contract_execution.py|tests/test_sanitize_sccache_stats.py)
          if [[ "$(git ls-tree "$BASE_SHA" -- "$path")" == '100644 blob '* &&
                "$(git ls-tree HEAD -- "$path")" == '100644 blob '* ]]; then
            continue
          fi
          ;;
      esac
      release_policy_test_only=false
      break
    done
  fi
  leaf_only=false
  leaf_candidate=true
  if (( ${#changed_files[@]} == 0 )); then
    leaf_candidate=false
  fi
  for path in "${changed_files[@]}"; do
    case "$path" in
      rust/services/issuance/src/*_tests.rs|rust/crates/oid4vp-contract/tests/contract_vectors.rs|rust/crates/oid4vp-contract/tests/transport_metadata.rs) ;;
      *) leaf_candidate=false; break ;;
    esac
  done
  if [[ "$leaf_candidate" == true ]]; then
    verified_leaves_file="$RUNNER_TEMP/ci-verified-test-leaves"
    if python3 tests/test_rust_test_only_docker_context.py \
      --emit-verified-leaves > "$verified_leaves_file"; then
      mapfile -d '' -t owned_leaves < "$verified_leaves_file"
      leaf_only=true
      for path in "${changed_files[@]}"; do
        owned=false
        for leaf in "${owned_leaves[@]}"; do
          if [[ "$path" == "$leaf" ]]; then
            owned=true
            break
          fi
        done
        if [[ "$owned" != true ]]; then
          leaf_only=false
          break
        fi
      done
    fi
  fi
  # Exact cfg(test) Issuance leaves with no separately owned DB cases.
  # Passport's ignored PostgreSQL cases stay on the broader route.
  renewal_unit_test_only=false
  if [[ "$leaf_only" == true &&
        "$EVENT_NAME" == pull_request ]]; then
    renewal_unit_test_only=true
    for path in "${changed_files[@]}"; do
      case "${path#rust/services/issuance/src/}" in
        initiation_didcomm/tests/initiation_didcomm_renewal_tests.rs|signing_http_response_tests.rs|token_rate_limit_http_tests.rs) ;;
        *) renewal_unit_test_only=false; break ;;
      esac
    done
  fi
  # These exact test-source cohorts and their six-context/sole-owner
  # proofs live in one checked-out verifier. Malformed, mixed, and
  # unproved diffs keep the complete Rust matrix.
  flow_test_only=false
  selfhost_test_only=false
  acceptance_candidate=true
  if [[ "$EVENT_NAME" == pull_request &&
        ${#changed_files[@]} -gt 0 ]]; then
    for path in "${changed_files[@]}"; do
      case "$path" in
        rust/crates/flow-acceptance/tests/*|rust/crates/selfhost-acceptance/tests/*) ;;
        *) acceptance_candidate=false; break ;;
      esac
    done
  else
    acceptance_candidate=false
  fi
  # This prefix can only reject; the checked-out exact-file and
  # six-context proofs below alone grant a narrower PR matrix.
  if [[ "$acceptance_candidate" == true ]]; then
    if acceptance_lane=$(printf '%s\0' "${changed_files[@]}" |
      python3 tests/test_rust_test_only_docker_context.py \
        --select-acceptance-test-lane); then
      case "$acceptance_lane" in
        flow) flow_test_only=true ;;
        selfhost) selfhost_test_only=true ;;
      esac
    fi
  fi
  contract_test_only=false
  contract_test_candidate=true
  acme_candidate=true
  if [[ "$EVENT_NAME" != pull_request || ${#changed_files[@]} -eq 0 ]]; then
    contract_test_candidate=false
  fi
  for path in "${changed_files[@]}"; do
    case "$path" in
      rust/crates/service-acceptance/tests/*|rust/services/signing-keys/tests/*) acme_candidate=false ;;
      rust/services/delegated-authority/src/commands/delegated_authority_command_tests.rs)
        acme_candidate=false
        if [[ "$(git ls-tree "$BASE_SHA" -- "$path")" != '100644 blob '* ||
              "$(git ls-tree HEAD -- "$path")" != '100644 blob '* ]]; then
          contract_test_candidate=false
          break
        fi
        ;;
      tests/fixtures/deployment_catalog_acme/*.rs)
        if [[ "$(git ls-tree "$BASE_SHA" -- "$path")" != '100644 blob '* ||
              "$(git ls-tree HEAD -- "$path")" != '100644 blob '* ]]; then
          contract_test_candidate=false
          break
        fi
        ;;
      *) contract_test_candidate=false; break ;;
    esac
  done
  # The prefix only rejects; exact ownership and all Rust contexts grant.
  if [[ "$contract_test_candidate" == true ]] &&
     printf '%s\0' "${changed_files[@]}" |
       python3 tests/test_rust_test_only_docker_context.py \
         --select-contract-tests; then
    contract_test_only=true
  fi
  integration_harness_only=false
  if (( ${#changed_files[@]} == 4 )) &&
     python3 scripts/ci/affected_components.py integration-harness-only; then
    integration_harness_only=true
  fi
  for path in "${changed_files[@]}"; do
    case "$path" in
      SELFHOST_BUNDLE.md)
        # The self-host bundle ships this file as a package asset.
        rust=true
        ;;
      *.md|docs/*|.github/ISSUE_TEMPLATE/*)
        ;;
      integrations/oid4vcgo/*)
        if [[ "$interop_only" == true ]]; then
          release=true
          security=true
        else
          all=true
        fi
        ;;
      ui/index.html)
        # The native installer validation embeds the entry document.
        ui=true
        rust=true
        security=true
        ;;
      ui/*|demo-apps/*)
        ui=true
        security=true
        ;;
      services/Dockerfile|services/Dockerfile.dockerignore|services/entrypoint.sh|services/auth/assets/*)
        rust=true
        python=true
        security=true
        ;;
      services/*|packages/*|requirements-services.txt)
        python=true
        security=true
        ;;
      contracts/python-value-fast-obligations.json)
        # Retain Rust qualification for contract metadata and also
        # run release-collected evidence/obligation ownership checks.
        rust=true
        release=true
        ;;
      tests/test_python_value_fast_obligations.py)
        # These exact test-only sources run in release pytest. Their
        # manifest inputs retain the Rust discovery/evidence owner;
        # implementation scripts, unknown siblings, and corpora
        # remain conservatively broad.
        release=true
        ;;
      rust/services/flow/src/request_object.rs|rust/services/flow/src/verification_submission.rs|rust/services/flow/src/http_verification.rs|rust/services/flow/src/http_providers.rs|rust/services/flow/src/providers.rs|rust/services/flow/src/connections.rs|rust/services/flow/src/config.rs|rust/services/flow/tests/haip_*|rust/services/signing-keys/src/flow_envelope.rs|rust/services/signing-keys/src/http.rs|rust/services/signing-keys/src/http/*.rs|rust/services/signing-keys/src/kms.rs|rust/services/signing-keys/src/kms_*.rs|rust/services/signing-keys/src/config.rs|rust/services/signing-keys/src/main.rs|rust/crates/oid4vp-contract/src/haip_key.rs)
        # These owners can change the live HAIP custody path even
        # when the OpenBao plugin source is untouched.
        rust=true
        openbao=true
        security=true
        ;;
      contracts/web-surface-routes.json|contracts/website-source-ownership.json|contracts/protocol-support-catalog.json)
        # These inputs define emitted UI ownership and customer/public routes.
        all=true
        ;;
      tests/fixtures/deployment_catalog_acme/*.rs)
        # These exact ACME test leaves run in the Contracts checkout. New
        # consumers or a wider diff retain the complete product matrix.
        if [[ "$contract_test_only" == true ]]; then
          rust=true
        else
          all=true
        fi
        ;;
      rust/*|proto/*|contracts/*)
        rust=true
        ;;
      openbao/*|docker/openbao-*|keycloak/openbao-provider/*|scripts/probe_keycloak_remote_rs256.py|scripts/sql/keycloak-kms-only-verify.sql)
        openbao=true
        rust=true
        security=true
        ;;
      release/stack-lock.json)
        # Patch coordinates alone keep the release and protocol checks. Any
        # other lock or source edit retains the full product qualification.
        if [[ "$integration_harness_only" == true ]] ||
           { (( ${#changed_files[@]} == 1 )) &&
             python3 scripts/ci/affected_components.py release-patch-only; }; then
          release=true
        else
          all=true
        fi
        ;;
      .github/workflows/cd.yml|scripts/selfhost_handoff_contract.py)
        if [[ "$integration_harness_only" == true ]]; then
          release=true
          security=true
        else
          all=true
        fi
        ;;
      .github/workflows/ci.yml|.github/actions/*|docker-compose*.yml|k8s/*)
        all=true
        ;;
      release/*|scripts/stack_tag_gate.py|scripts/release_transaction.py|.github/stack-tag-policy.json)
        release=true
        ;;
      tests/test_stack_tag_gate.py|tests/test_release_transaction.py|tests/test_stack_release_contract.py|tests/test_build_stack_manifest.py|tests/test_prepare_official_beta_release.py|tests/test_stack_pre_promotion.py)
        # The release lane executes the complete root Python test
        # suite. These exact test sources do not enter runtime
        # images; unknown siblings retain the full PR matrix.
        release=true
        ;;
      tests/test_check_release_absent.py|tests/test_github_release_environment_preflight.py|tests/test_release_environment_workflow_contract.py|tests/test_create_local_release_manifest.py|tests/test_local_beta_release_runner.py)
        # These exact release-environment/manifest contract tests
        # also run in the required release lane, not service images.
        release=true
        ;;
      tests/test_sanitize_sccache_stats.py|tests/test_oss_boundary.py|tests/test_public_protocol_documentation.py|tests/test_gateway_public_protocol_contract.py|tests/test_public_vector_execution.py|tests/test_ci_database_groups.py|tests/test_rust_ownership.py|tests/test_ci_workflow_performance.py)
        # These test-only policy and fixture guards are collected by
        # the root release pytest step, with no other CI/image owner.
        # Their implementation inputs still retain their own lanes.
        release=true
        ;;
      tests/test_kubernetes_resolved_runtime.py|tests/test_base_native_runtime_fixture.py|tests/test_envoy_native_configuration.py|tests/test_flow_public_startup.py|tests/test_selfhost_runtime_model.py|tests/test_passport_supported_rust_model.py|tests/test_passport_supported_compose_ownership.py)
        # These exact fixture-policy test sources run in root release
        # pytest. Renderers, acceptance targets, and unknown siblings
        # retain the broad source-input selection below.
        release=true
        ;;
      tests/test_issuance_rust_candidate.py|tests/test_kubernetes_native_issuance.py|tests/test_shared_rust_service_image.py|tests/test_passport_supported_provisioning_producer.py|tests/test_issuance_passport_native_compose.py|tests/test_conformance_native.py|tests/test_passport_supported_disposable_compose.py|tests/test_gateway_rust_cutover.py)
        # These exact model/Compose policy test sources are collected
        # by root release pytest, not runtime images or another CI
        # job. Production inputs and unknown test siblings stay broad.
        release=true
        ;;
      tests/test_issuance_consumer_bindings.py|tests/test_kubernetes_app_service_coverage.py|tests/test_check_kubernetes_services_release.py|tests/test_kubernetes_token_hmac_secret.py|tests/test_passport_supported_k8s_deployment.py|tests/test_passport_supported_consumer_routing.py)
        # These exact Kubernetes/consumer policy test sources run in
        # root release pytest. Their source scripts, manifests, and
        # unknown test siblings keep their existing broad selection.
        release=true
        ;;
      tests/test_rust_contract_execution.py|tests/test_passport_supported_infra_images.py|\
      tests/test_beta_passport_selector.py|tests/test_ui_release_asset_bootstrap.py)
        # Root release pytest owns these regular test-source edits with full setup.
        # Runtime inputs and additions, deletions or file mode changes stay broad.
        if [[ "$EVENT_NAME" == pull_request &&
              "$(git ls-tree "$BASE_SHA" -- "$path")" == '100644 blob '* &&
              "$(git ls-tree HEAD -- "$path")" == '100644 blob '* ]]; then
          release=true
        else
          all=true
        fi
        ;;
      tests/test_signing_response_reference.py|tests/test_token_rate_reference.py)
        # Frozen-reference guards are collected by root release
        # pytest only. Their corpora and native Rust consumers keep
        # the existing Rust selection; capture scripts stay broad.
        release=true
        ;;
      tests/test_didcomm_native_consumer_ownership.py)
        if [[ "$didcomm_release_test_only" == true ]]; then
          release=true
        else
          all=true
        fi
        ;;
      .github/workflows/verification-candidate-*.yml|tests/test_verification_candidate_*.py)
        verification=true
        release=true
        ;;
      scripts/runner-routing-label-policy.ps1|scripts/runner-host-capacity-policy.ps1|tests/test_runner_routing_labels.py)
        # These host-registration inputs are checked by the root
        # release pytest suite; they are not public image inputs.
        # Manual self-hosted workflows retain their own preflights.
        release=true
        ;;
      scripts/collect_passport_python_deletion_cutover.py|scripts/read_protected_passport_artifact.py|scripts/verify_passport_beta_protected_cutover.py|scripts/verify_passport_predeletion_producer.py|tests/test_read_protected_passport_artifact.py|tests/test_verify_passport_beta_protected_cutover.py|tests/test_verify_passport_predeletion_producer.py)
        # These archived evidence inputs are covered by release pytest.
        # Keep security scanning for changes to the evidence validators.
        release=true
        security=true
        ;;
      scripts/passport_supported_provisioning_plan.py|scripts/passport_supported_provisioning_producer.py|tests/test_passport_supported_certificate_rehearsal.py|tests/test_passport_supported_provisioning_plan.py)
        # The Passport provisioning and rehearsal tools run in their dedicated
        # workflows. Root release pytest covers their shared script contracts.
        release=true
        security=true
        ;;
      tests/package.json|tests/package-lock.json)
        # The browser gate and security job validate these test dependencies.
        # The Rust lane owns the separate ui/ browser lock.
        ui=true
        security=true
        ;;
      tests/test_ui_dependency_security.py)
        security=true
        ;;
      tests/test_reload_kubernetes_legacy_workloads.py)
        # Helm owns this test source and reports to CI Gate. Narrow only
        # regular modifications; additions, removals and type changes stay full.
        if [[ "$(git ls-tree "$BASE_SHA" -- "$path")" != '100644 blob '* ||
              "$(git ls-tree HEAD -- "$path")" != '100644 blob '* ]]; then
          all=true
        fi
        ;;
      scripts/ci/build_auth_preview.sh|scripts/ci/run_auth_preview.sh|tests/test_auth_preview_script_contract.py)
        # These exact preview-only entry points are consumed by the protected,
        # manually dispatched Auth preview workflow, not a product image.
        # Root release pytest exercises their fail-closed shell contract; keep
        # security scanning and public protocol checks. Unproved changes stay full.
        before_mode=$(git ls-tree "$BASE_SHA" -- "$path" | cut -d ' ' -f 1)
        after_mode=$(git ls-tree HEAD -- "$path" | cut -d ' ' -f 1)
        if [[ "$before_mode" == "$after_mode" &&
              ( "$after_mode" == 100644 || "$after_mode" == 100755 ) ]]; then
          release=true
          security=true
        else
          all=true
        fi
        ;;
      tests/*|scripts/*|.github/workflows/*|.github/codeql/*|.dockerignore)
        all=true
        ;;
      *)
        # Unknown paths deliberately receive the complete suite.
        all=true
        ;;
    esac
  done
fi

if [[ "$EVENT_NAME" == pull_request ]]; then
  for path in "${changed_files[@]}"; do
    case "$path" in
      .github/workflows/kubernetes-chart.yml|\
      deploy/helm/*|\
      deploy/k3s/*|\
      deploy-config/catalog/kubernetes-secrets.json|\
      deploy-config/catalog/kubernetes-application-tokens.json|\
      deploy-config/catalog/kubernetes-bootstrap-required.json|\
      deploy-config/catalog/secrets.json|\
      deploy-config/stacks/kubernetes-production.json|\
      scripts/prepare_kubernetes_helm_values.py|\
      scripts/bootstrap_kubernetes_openbao.py|\
      scripts/stage_kubernetes_application_credentials.py|\
      scripts/stage_kubernetes_renewal_credentials.py|\
      scripts/activate_kubernetes_application_credentials.py|\
      scripts/activate_kubernetes_renewal_credentials.py|\
      scripts/kubernetes_application_state.py|\
      scripts/inspect_kubernetes_legacy_credentials.py|\
      scripts/recover_kubernetes_legacy_credentials.py|\
      scripts/reload_kubernetes_legacy_workloads.py|\
      scripts/kubernetes_legacy_recovery_sources.py|\
      scripts/kubernetes_legacy_recovery_lineage.py|\
      deploy-config/bundles/selfhost.json|\
      scripts/installer_*.py|\
      scripts/verify_installer_provenance.py|\
      scripts/build_selfhost_image_lock.py|\
      scripts/release_transaction.py|\
      scripts/stack_tag_gate.py|\
      scripts/passport_remote_tls.py|\
      scripts/provision_selfhost_disposable_tls.py|\
      scripts/sync_helm_keycloak_scripts.py|\
      config/keycloak-kubernetes/11id-realm.json|\
      scripts/setup-keycloak.sh|\
      scripts/setup-keycloak-selfhost-production.sh|\
      scripts/load-secrets-env.sh|\
      services/entrypoint.sh|\
      tests/test_marty_helm_chart.py|\
      tests/test_prepare_kubernetes_helm_values.py|\
      tests/test_bootstrap_kubernetes_openbao.py|\
      tests/test_stage_kubernetes_application_credentials.py|\
      tests/test_stage_kubernetes_renewal_credentials.py|\
      tests/test_activate_kubernetes_application_credentials.py|\
      tests/test_activate_kubernetes_renewal_credentials.py|\
      tests/test_kubernetes_application_state.py|\
      tests/test_inspect_kubernetes_legacy_credentials.py|\
      tests/test_recover_kubernetes_legacy_credentials.py|\
      tests/test_reload_kubernetes_legacy_workloads.py|\
      tests/test_kubernetes_legacy_recovery_sources.py|\
      tests/test_kubernetes_legacy_recovery_lineage.py|\
      tests/scripts/run-kubernetes-acceptance.cjs|\
      tests/scripts/run-kubernetes-acceptance.test.cjs|\
      tests/scripts/run-external-oidc-login*.cjs|\
      contracts/gateway-routes.json|\
      contracts/gateway-public-openapi-schemas.json|\
      scripts/ci/kubernetes-chart-tests.txt)
        helm_chart=true
        break
        ;;
    esac
  done
fi

if [[ "$all" == true ]]; then
  ui=true
  python=true
  rust=true
  # The dedicated job owns the chart roster for every full qualification.
  helm_chart=true
  openbao=true
  release=true
  verification=true
  security=true
fi

if [[ "$ui" == true ]]; then
  website=true
fi

if [[ "$rust" == true ]]; then
  rust_runtime=true
  if [[ "$service_packages_only" == true ]]; then
    rust_runtime=false
    printf -v rust_matrix '"%s",' "${service_group_list[@]}"
    rust_matrix="[${rust_matrix%,}]"
  elif [[ "${flow_test_only:-false}" == true && "$all" == false &&
          "$EVENT_NAME" == pull_request ]]; then
    rust_runtime=false
    rust_matrix='["flow"]'
  elif [[ "${selfhost_test_only:-false}" == true && "$all" == false &&
          "$EVENT_NAME" == pull_request ]]; then
    rust_runtime=false
    rust_matrix='["selfhost"]'
  elif [[ "${contract_test_only:-false}" == true && "$all" == false &&
          "$EVENT_NAME" == pull_request ]]; then
    rust_runtime=false
    rust_matrix='["contracts"]'
    acme_fixture_only="$acme_candidate"
  elif [[ "${renewal_unit_test_only:-false}" == true && "$all" == false &&
          "$EVENT_NAME" == pull_request ]]; then
    rust_runtime=false
    rust_matrix='["renewal-unit"]'
  elif [[ "${leaf_only:-false}" == true && "$all" == false &&
        "$EVENT_NAME" == pull_request ]]; then
    rust_runtime=false
    rust_matrix='["contracts"]'
  fi
fi

{
  printf 'all=%s\n' "$all"
  printf 'ui_source_only=%s\n' "$ui_source_only"
  printf 'ui=%s\n' "$ui"
  printf 'website=%s\n' "$website"
  printf 'website_only=%s\n' "$website_only"
  printf 'entrypoint_docs_only=%s\n' "$entrypoint_docs_only"
  printf 'python=%s\n' "$python"
  printf 'rust=%s\n' "$rust"
  printf 'rust_runtime=%s\n' "$rust_runtime"
  printf 'service_packages_only=%s\n' "$service_packages_only"
  printf 'acme_fixture_only=%s\n' "$acme_fixture_only"
  printf 'rust_matrix=%s\n' "$rust_matrix"
  printf 'openbao=%s\n' "$openbao"
  printf 'helm_chart=%s\n' "$helm_chart"
  printf 'rollback_test_only=%s\n' "$rollback_test_only"
  printf 'didcomm_release_test_only=%s\n' "$didcomm_release_test_only"
  printf 'k8s_policy_test_only=%s\n' "$k8s_policy_test_only"
  printf 'release_policy_test_only=%s\n' "$release_policy_test_only"
  printf 'release=%s\n' "$release"
  printf 'verification=%s\n' "$verification"
  printf 'security=%s\n' "$security"
} >> "$GITHUB_OUTPUT"

python3 scripts/ci/affected_components.py emit
