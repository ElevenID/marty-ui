# Same-source, same-builder service image experiment. Normal CI and release
# build invocations do not use this file. This graph emits no images or caches.
variable "MARTY_UI_SHA" {
  default = "unknown"
}

variable "PRIVATE_FORKS_ENABLED" {
  default = "false"
}

group "default" {
  targets = ["public-selfhost", "ci-runtime"]
}

target "source" {
  context = "."
  platforms = ["linux/amd64"]
  args = {
    MARTY_RELEASE_VERSION = "ci"
    MARTY_UI_SHA = MARTY_UI_SHA
    PRIVATE_FORKS_ENABLED = PRIVATE_FORKS_ENABLED
  }
}

target "release-dependencies" {
  inherits = ["source"]
  dockerfile = "services/Dockerfile"
  target = "rust-service-dependencies"
}

target "public-selfhost" {
  inherits = ["source"]
  dockerfile = "services/Dockerfile"
  args = {
    SERVICE_NAME = "issuance_native"
  }
  output = ["type=cacheonly"]
}

target "ci-runtime" {
  inherits = ["source"]
  name = "ci-${service}"
  matrix = {
    service = [
      "event_stream",
      "issuance",
      "gateway",
      "revocation_profile",
      "signing_keys",
      "notification",
      "flow",
      "organization",
      "credential_template",
      "presentation_policy",
      "trust_profile",
      "applicant",
      "device_registration",
      "verification",
      "deployment_profile",
      "compliance_profile"
    ]
  }
  dockerfile = "rust/services/Dockerfile.ci"
  target = service
  contexts = {
    ci-release-dependencies = "target:release-dependencies"
  }
  output = ["type=cacheonly"]
}
