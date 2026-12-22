#!/usr/bin/env bash
# The recovery and policy-handoff probes exercise the packaged issuer over stdio.
set -euo pipefail
cd "$(dirname "$0")/../../integrations/oid4vcgo"
export GOTOOLCHAIN=local
go mod download
go mod verify
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "$RUNNER_TEMP/marty-oid4vcgo-issuer" ./cmd/issuer
sudo install -m 0755 "$RUNNER_TEMP/marty-oid4vcgo-issuer" /usr/local/bin/marty-oid4vcgo-issuer
