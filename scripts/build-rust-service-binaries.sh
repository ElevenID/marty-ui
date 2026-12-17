#!/bin/sh
set -eu

# Both image targets share the normal KMS-only primary service feature graph.
mode=${1:-}
case "$mode" in
  default|primary|primary-libraries|approval|delegated-use|primary-export) shift ;;
  *) echo "expected default, primary, primary-libraries, approval, delegated-use or primary-export build mode" >&2; exit 2 ;;
esac

# Local source builders may request deterministic, offline compiler telemetry.
# Reject package, feature, profile and arbitrary Cargo overrides.
for option in "$@"; do
  case "$option" in
    --offline|-j1|--message-format=json) ;;
    *) echo "unsupported service build option" >&2; exit 2 ;;
  esac
done

# Build the binaries exercised by ordinary CI and keep every dedicated
# package selector so Cargo resolves the same features as the full export.
if [ "$mode" = primary-export ]; then
  exec cargo build --locked --release "$@" \
    -p marty-event-stream \
    -p marty-gateway --bin marty-gateway \
    -p marty-revocation-profile \
    -p marty-signing-keys --bin marty-signing-keys --bin marty-passport-callback-signer --bin marty-passport-callback-signer-supported \
    -p marty-notification \
    -p marty-flow \
    -p marty-organization --bin marty-organization \
    -p marty-credential-template --bin marty-credential-template \
    -p marty-presentation-policy \
    -p marty-trust-profile \
    -p marty-applicant \
    -p marty-device-registration \
    -p marty-verification-service --bin marty-verification-service \
    -p marty-issuance-service --bin marty-issuance-service --bin marty-passport-beta-bureau --bin marty-passport-provider-ingress \
    -p marty-deployment-profile \
    -p marty-compliance-profile
fi

# Keep the package selection identical for the protected library and binary stages.
build_primary() {
  cargo build --locked --release "$@" \
    -p marty-event-stream \
    -p marty-gateway \
    -p marty-revocation-profile \
    -p marty-signing-keys \
    -p marty-notification \
    -p marty-flow \
    -p marty-organization \
    -p marty-auth \
    -p marty-credential-template \
    -p marty-presentation-policy \
    -p marty-trust-profile \
    -p marty-applicant \
    -p marty-device-registration \
    -p marty-verification-service \
    -p marty-issuance-service \
    -p marty-passport-keyless-edge \
    -p marty-keyless-grpc-bridge \
    -p marty-deployment-profile \
    -p marty-compliance-profile
}

if [ "$mode" = primary-libraries ]; then
  build_primary "$@" --lib
  exit 0
fi

if [ "$mode" = default ] || [ "$mode" = primary ]; then
  build_primary "$@" \
    --bin marty-event-stream \
    --bin marty-gateway \
    --bin marty-revocation-profile \
    --bin marty-signing-keys \
    --bin marty-passport-callback-signer \
    --bin marty-passport-callback-signer-supported \
    --bin marty-notification \
    --bin marty-flow \
    --bin marty-organization \
    --bin marty-passport-acceptance-api-key \
    --bin marty-installer-organization-api-key \
    --bin marty-auth \
    --bin marty-credential-template \
    --bin marty-presentation-policy \
    --bin marty-verifier-positive-gate \
    --bin marty-trust-profile \
    --bin marty-applicant \
    --bin marty-device-registration \
    --bin marty-verification-service \
    --bin marty-issuance-service \
    --bin marty-passport-beta-bureau \
    --bin marty-passport-provider-ingress \
    --bin marty-passport-keyless-edge \
    --bin marty-passport-tls-bootstrap \
    --bin marty-feature-identity-bootstrap \
    --bin marty-oidf-keyless-edge \
    --bin marty-acme-http01 \
    --bin marty-keyless-grpc-bridge \
    --bin marty-deployment-profile \
    --bin marty-compliance-profile
fi

# Approval and lifecycle commands are separate hosts with separate database
# authorities. Keep both in the authenticated services image; runtime selection
# never imports an unqualified host binary.
if [ "$mode" = default ] || [ "$mode" = approval ]; then
  cargo build --locked --release "$@" -p marty-delegated-authority \
    --bin marty-delegation-approval --bin marty-delegation-commands
fi

# Keep the delegated-use host on its own normal (non-test) Cargo feature graph.
if [ "$mode" = default ] || [ "$mode" = delegated-use ]; then
  exec cargo build --locked --release "$@" -p marty-delegated-use --bin marty-delegated-use
fi
