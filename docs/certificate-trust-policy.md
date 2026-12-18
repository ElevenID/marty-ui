# Governed certificate verification

The saved organization TrustProfile is the authority for certificate validation.
An OID4VP presentation cannot supply different roots, pins, certificate rules, or
an affirmative trust result. The native mdoc adapter resolves the owner document
through Marty Core and checks that Core's authenticated result retains the exact
resolved policy provenance before projecting claims.

The certificate-policy contract is proposed in
[Marty-Protocol/Marty-Protocol#52](https://github.com/Marty-Protocol/Marty-Protocol/pull/52).
Source qualification pins the merged upstream contract at `2d9c65dc6b59f1c76b15a86881253535ff89c572`.

## Owner controls and migration

The public API and console round-trip these named TrustProfile controls:

- `allowed_algorithms`, `min_key_size_rsa`, `min_key_size_ec`,
  `require_key_usage`, `max_chain_depth`, and `allow_self_signed`;
- `certificate_policy.trust_anchor_validity` and
  `certificate_policy.trust_anchor_constraints`, each `SUPPLIED_ONLY` or `ALWAYS`;
- `certificate_policy.direct_pin_self_signature`, `REQUIRE` or `NOT_REQUIRED`;
- source `enabled`, source purposes, and the configured certificate material;
- time requirements, including exact second freshness windows, clock skew,
  `require_not_before`, and `require_expiration`;
- revocation mode, exact second cache lifetime, and selected revocation methods.

Marty's certificate consumers support `require_key_usage=true`. A selected
certificate profile with `false` fails with an unsupported-policy error before
verification or successful provenance is returned. An owner must explicitly
enable this setting before using that profile for certificate verification.
The API and console still store and round-trip `false`; its existing meaning for
JWK-based verification is unchanged. Dormant certificate material does not impose
this consumer restriction on a JWK-based operation.

Required document-signer usage, signatures, and structural checks remain
mandatory. `allow_self_signed` does not grant authority to a presented root.
Only configured owner material can establish an anchor or direct pin.

This integration belongs to the next Marty Core minor release (`0.3`), rather than a
`0.2.x` patch. Core's generic certificate API now requires KeyUsage on intermediate
CAs through upstream certval. Before deployment, identify the active attestation
and status-list providers and check their supported intermediate chains for this
requirement. A stored root or a successful direct-root fixture does not establish
that compatibility.

Existing certificate profiles without `certificate_policy` remain readable and
editable. They cannot activate or complete governed certificate verification
until an owner explicitly chooses and saves all three certificate policy values.
The editor displays this migration state and a **Choose rules** action. It does
not silently select rules during an unrelated name or description edit. Existing
noncertificate profiles do not acquire a certificate policy automatically.

The visible creation selection is `SUPPLIED_ONLY`, `SUPPLIED_ONLY`, and
`NOT_REQUIRED`. This preserves the distinction between direct configured pin
identity and a required self-signature. Owners can select stricter anchor and
pin rules. Existing selections are retained on edit. New console certificate
profiles select credential status checking and leave certificate CRL/OCSP methods
unselected; existing saved method choices are never overwritten by these defaults.

Stored hour-valued cache/freshness controls deserialize losslessly into seconds.
New persistence writes a single seconds value. Conflicting legacy and current
duration values fail instead of being rounded or silently preferred. A
300-second cache lifetime or 90-second freshness window remains exact through
API, persistence, readback, and Core resolution. The specialized managed SD-JWT
authority contract retains its existing hour-valued representation; controls it
cannot represent are explicitly included in its unsupported-configuration
decision, so they cannot be silently weakened.

Public readback preserves disabled source state. Disabled certificate material
does not regain authority when read by another consumer. Registry-discovered
material is part of the exact owner document used for a decision, and a later
material change changes its content-addressed revision.

## Flow authority and provenance

The saved PresentationPolicy determines which TrustProfiles may govern a
credential. A requirement's profile takes precedence over the saved policy's
default. A request's `trust_profile_id` is a consistency check; it cannot replace
the saved selection.

At Flow start, the presentation-policy owner resolves certificate profiles for
the saved `MDOC` requirements. Other formats do not acquire mdoc migration or
revocation requirements from dormant certificate material in a shared profile.
Flow freezes the validated provenance with its existing private
presentation-request snapshot. The workload gRPC transport carries that frozen
set. At evaluation, the producer resolves the actual selected profile and rejects
an absent or changed binding. It reloads owner state after asynchronous status
and policy work and rejects any change before completion.

A profile reference contains its ID, the SHA-256 digest of the exact evaluated
owner document, and an opaque revision equal to the digest's bare hexadecimal
value. The separate effective-policy and trust-material digests identify what
the certificate engine applied. These digests check correspondence; they are
not authorization and cannot promote caller JSON into trusted policy objects.

Alternative requirements may leave profiles unused. A successful evaluation
therefore returns a validated subset of the frozen set, independent of ordering.
Any returned profile or material revision outside that set fails finalization.
An authenticated mdoc result cannot finalize with an empty certificate binding.
Only an authenticated native result produces an applied-policy binding; a
failed kernel attempt does not turn a planned profile into proof evidence.

The internal evaluation result and persisted Flow result retain these bindings.
The public policy-evaluation and verification-result response projections keep
their declared schemas; they do not expose the internal provenance collection.

## Status and consumer capabilities

The mdoc adapter retains the same opaque resolved policy and authenticated proof
across external status continuation. Its clock advances from the verifier's
initial observation by elapsed time; it does not freeze verification time during
I/O. Authentication and exact policy provenance are checked again after status
work. When an evaluation combines items or profile candidates, the orchestrator
retains every accepted mdoc proof until all item work and final owner snapshot
refreshes finish. It then takes one fresh verifier clock observation and checks
every retained proof, owner relationship, status cache lifetime, and authenticated
external status deadline before combining results. Linked authorization uses
the retained, unchanged policy snapshot and the updated status facts. An earlier
item cannot keep a stale clear status because a later item has a newer observation.
A status response cannot extend the authenticated credential or certificate
lifetime.

Mixed combinations revalidate existing retained SD-JWT/DCQL or profiled JWT-VC
proofs at that same final observation. An accepted format represented only by
earlier validity booleans cannot join a combined mdoc decision: it receives an
explicit live-proof capability error until its adapter retains equivalent native
validity evidence. Earlier observations are never relabeled as current evidence.

Certificate CRL/OCSP evidence and credential status are independent obligations.
The current mdoc Flow consumer has no provisioned certificate CRL/OCSP evidence
path. A profile requiring those methods with `HARD_FAIL` receives an actionable
consumer-capability error. The TrustProfile API does not globally forbid that
configuration because another consumer can supply offline evidence.

Credential status is enforced after the existing external and managed-owner
lookups. An absent external declaration is not manufactured as an unknown second
authority. When an external declaration exists, a managed `ACTIVE` observation
cannot erase its unresolved or denied state. Known authenticated revocation
rejects in every mode. Required `HARD_FAIL` status without a current clear
observation rejects; `SOFT_FAIL` retains a warning.

Clear observations must fit the profile's cache lifetime, and authenticated
external expiry remains an independent upper bound. A zero cache lifetime
requires an observation from the current evaluation. This consumer performs live
lookups and has no offline status cache; its offline-grace permission does not
automatically extend stale or expired status evidence.

## Focused regression coverage

Tests cover explicit legacy migration, source-enabled and canonical control
roundtrips, exact second persistence and legacy conversion, conflicting input,
invalid binding shapes, changed/missing certificate authority at finalization,
unused alternatives, native signed mdoc provenance correspondence, retained proof
revalidation, and profile-required status freshness. Existing owner authorization
and specialized managed evidence contracts remain the governing boundaries.
