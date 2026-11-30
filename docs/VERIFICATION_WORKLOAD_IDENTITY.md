# Verification workload identity

Production calls across the presentation-policy and Flow verification gRPC
boundaries use mutually authenticated TLS in addition to the internal service
token. The token remains defense in depth; authorization is based only on the
URI SAN proven by the client certificate.

The presentation-policy service denies every application RPC by default. Its
production allowlist is:

| RPC | Authorized certificate URI SANs |
| --- | --- |
| `GetPolicy` | `spiffe://marty.internal/service/flow`, `spiffe://marty.internal/service/verification` |
| `EvaluatePresentation` | `spiffe://marty.internal/service/flow`, `spiffe://marty.internal/service/verification` |

This prevents another workload that obtains the shared service token from
submitting attacker-controlled verification material or invoking policy
mutation RPCs. Health and reflection remain interceptor-exempt, although the
mTLS listener still requires a certificate at the transport layer.

The Flow service also denies every application RPC by default. Its production
allowlist is:

| RPC | Authorized certificate URI SAN |
| --- | --- |
| `StartBoundVerification` | `spiffe://marty.internal/service/auth` |
| `ApplicationApproved` | `spiffe://marty.internal/service/applicant` |

The former Auth-only `StartVerification` privilege is retired. No workload is
authorized for that unbound RPC. Auth must resolve the organization/application
binding through `StartBoundVerification`; service tokens or an Auth workload
certificate cannot restore static policy selection.

Public HTTP verification and SIOP starts remain user operations and always
require active `verification:execute` membership. A caller-controlled user ID,
including a non-UUID string such as `auth-service`, is never service identity.

## Certificate profile

Use a dedicated internal workload CA. Do not use a public web PKI CA or an
issuer that allows arbitrary workloads to request one of the authorized URI
SANs.

- `pp_workload_server_cert`: server-auth certificate with a DNS SAN matching
  `presentation-policy` (and the cluster-qualified service name where used).
- `flow_workload_client_cert`: client-auth certificate with the exact URI SAN
  `spiffe://marty.internal/service/flow`.
- `flow_workload_server_cert`: server-auth certificate with a DNS SAN matching
  `flow` (and the cluster-qualified service name where used).
- `auth_workload_client_cert`: client-auth certificate with the exact URI SAN
  `spiffe://marty.internal/service/auth`.
- `verification_workload_client_cert`: client-auth certificate with the exact
  URI SAN `spiffe://marty.internal/service/verification`.
- Each certificate has its own private key. Never copy a client private key to
  another workload.
- Keep certificate lifetimes short, automate rotation, and retain overlap
  between old and new CA bundles during CA rotation.

The runtime relies on the TLS library for chain, expiry, hostname, key usage,
and proof-of-private-key checks. Application authorization compares the exact
authenticated URI SAN; a caller-provided header is never treated as identity.

## Secret inputs

Docker self-host installations place these files in `SELFHOST_SECRET_DIR`:

- `workload_identity_ca_cert`
- `pp_workload_server_cert`, `openbao_tls_ca_cert`, and `pp_tls_kms_token`
- `flow_workload_client_cert`, `openbao_tls_ca_cert`, and `flow_client_tls_kms_token`
- `flow_workload_server_cert`, `openbao_tls_ca_cert`, and `flow_server_tls_kms_token`
- `auth_workload_client_cert`, `openbao_tls_ca_cert`, and `auth_tls_kms_token`
- `verification_workload_client_cert`, `openbao_tls_ca_cert`, and
  `verification_tls_kms_token`
- `deployment_profile_workload_client_cert`, `openbao_tls_ca_cert`, and
  `deployment_profile_tls_kms_token`
- `compliance_profile_workload_client_cert`, `openbao_tls_ca_cert`, and
  `compliance_profile_tls_kms_token`

Kubernetes installations provide the equivalent values through either the
value or `_FILE` form of these variables before running `setup-secrets`:

- `MARTY_WORKLOAD_IDENTITY_CA_CERT`
- `PP_WORKLOAD_SERVER_CERT`, `OPENBAO_TLS_CA_CERT`, and `PP_TLS_KMS_TOKEN`
- `FLOW_WORKLOAD_CLIENT_CERT`, `OPENBAO_TLS_CA_CERT`, and `FLOW_CLIENT_TLS_KMS_TOKEN`
- `FLOW_WORKLOAD_SERVER_CERT`, `OPENBAO_TLS_CA_CERT`, and `FLOW_SERVER_TLS_KMS_TOKEN`
- `AUTH_WORKLOAD_CLIENT_CERT`, `OPENBAO_TLS_CA_CERT`, and `AUTH_TLS_KMS_TOKEN`
- `VERIFICATION_WORKLOAD_CLIENT_CERT`, `OPENBAO_TLS_CA_CERT`, and
  `VERIFICATION_TLS_KMS_TOKEN`
- `DEPLOYMENT_PROFILE_WORKLOAD_CLIENT_CERT`, `OPENBAO_TLS_CA_CERT`, and
  `DEPLOYMENT_PROFILE_TLS_KMS_TOKEN`
- `COMPLIANCE_PROFILE_WORKLOAD_CLIENT_CERT`, `OPENBAO_TLS_CA_CERT`, and
  `COMPLIANCE_PROFILE_TLS_KMS_TOKEN`

The deployment helper creates separate Kubernetes Secrets and each pod mounts
only its scoped TLS signer token and public certificates. Certificate material is mandatory outside development;
missing or partial configuration stops the affected service before it can
process verification traffic.
