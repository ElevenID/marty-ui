"""Serialize one protected, reviewed first-administrator authorization.

The existing stack-release environment must review the provider account proof
and the observed unbound Organization member before approving this operation.
This helper authenticates the protected workflow context and exact review hash;
it does not convert email, discovery or an unsigned assertion into account proof.
The native consumer independently verifies original release admission, payload
provenance, installation/session custody and both owner receipts before handoff.
No signature is created by this helper; only the pinned promotion workflow signs.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import re
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import installer_release as release
import verify_installer_provenance as provenance
from installer_candidate_authorize import write_exclusive

REVIEW = 'elevenid.installer-managed-auth-review/v1'
AUTHORIZATION = 'elevenid.installer-managed-auth-authorization/v1'
BOUNDARY = 'elevenid.installer-managed-auth-review-boundary/v1'


def identifier(value, *, version=None):
    release.require(isinstance(value, str), 'identifier is absent')
    parsed = uuid.UUID(value)
    release.require(str(parsed) == value and parsed.int != 0
                    and (version is None or parsed.version == version), 'identifier is not canonical')


def digest(value):
    release.require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None,
                    'digest differs')


def instant(value):
    release.require(isinstance(value, str) and len(value) <= 64, 'timestamp is absent')
    parsed = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    release.require(parsed.tzinfo is not None, 'timestamp has no offset')
    return parsed.astimezone(dt.timezone.utc)


def bounded(value, maximum):
    release.require(isinstance(value, str) and 0 < len(value) <= maximum and value.isascii()
                    and value == value.strip() and all(ord(char) >= 32 and ord(char) != 127 for char in value),
                    'review text differs')


def produce(*, reviewed_payload, reviewed_sha256, output, source_sha, release_tag, environment=None):
    environment = os.environ if environment is None else environment
    repository = provenance.workflow_repository(environment, workflow=release.PROMOTION_WORKFLOW)
    # The native consumer's existing verify() pins this repository route. A
    # renamed-route migration must be reviewed in that trust owner first.
    release.require(repository == release.REPOSITORY, 'native grant verifier producer pin differs')
    release.sha(environment.get('GITHUB_SHA'))
    release.sha(source_sha)
    release.classify_release_tag(release_tag)
    run_id, attempt = int(environment['GITHUB_RUN_ID']), int(environment['GITHUB_RUN_ATTEMPT'])
    release.positive(run_id)
    release.positive(attempt)
    raw = reviewed_payload.encode('utf-8')
    release.require(0 < len(raw) <= 65536, 'review exceeds bound')
    digest(reviewed_sha256)
    release.require(hashlib.sha256(raw).hexdigest() == reviewed_sha256, 'reviewed payload changed')
    value = release.decode(raw)
    release.exact(value, {'schema', 'boundary', 'review'}, 'managed authentication review')
    release.require(value['schema'] == REVIEW, 'review schema differs')
    boundary, review = value['boundary'], value['review']
    release.exact(boundary, {
        'schema', 'installation_id', 'request_id', 'source_sha', 'release_tag', 'inventory_sha256',
        'operator_sha256', 'installation_sha256', 'compose_session_sha256', 'organization_inspection_sha256', 'member_id', 'external_selection_sha256',
        'provider_registry_sha256', 'organization_id', 'issuer', 'client_id', 'application_id', 'created_at',
    }, 'installation review boundary')
    release.require(boundary['schema'] == BOUNDARY and boundary['source_sha'] == source_sha
                    and boundary['release_tag'] == release_tag and boundary['application_id'] == 'oidc-login',
                    'installation release identity differs')
    for key in ('installation_id', 'request_id', 'organization_id', 'member_id'):
        identifier(boundary[key])
    for key in ('inventory_sha256', 'operator_sha256', 'installation_sha256', 'compose_session_sha256', 'organization_inspection_sha256',
                'external_selection_sha256', 'provider_registry_sha256'):
        digest(boundary[key])
    bounded(boundary['issuer'], 2048)
    issuer = urlsplit(boundary['issuer'])
    release.require(issuer.scheme == 'https' and issuer.hostname and not issuer.username and not issuer.password
                    and not issuer.query and not issuer.fragment and issuer.path.endswith('/auth/v1'),
                    'registered issuer differs')
    identifier(boundary['client_id'])
    release.exact(review, {
        'member_id', 'principal_id', 'subject', 'provider_identity_evidence_sha256', 'provider_identity_verified_at',
        'flow_definition_id', 'flow_definition_version', 'flow_definition_name', 'provider_registration', 'created_at', 'expires_at',
    }, 'first-administrator review')
    identifier(review['member_id'])
    identifier(review['principal_id'], version=4)
    identifier(review['flow_definition_id'], version=4)
    # Match the Organization identity-link owner before signing a grant that
    # would otherwise fail only after its immutable apply intent was written.
    bounded(review['subject'], 255)
    release.require(all(ord(char) >= 33 for char in review['subject']),
                    'provider subject differs from native identity-link scope')
    bounded(review['flow_definition_name'], 128)
    release.require(review['member_id'] == boundary['member_id'] and review['principal_id'] != review['subject']
                    and type(review['flow_definition_version']) is int and review['flow_definition_version'] == 1,
                    'canonical first-administrator identity or Flow version differs')
    digest(review['provider_identity_evidence_sha256'])
    registered = review['provider_registration']
    release.exact(registered, {'id', 'revision', 'configuration_digest'}, 'provider registration')
    release.require(isinstance(registered['id'], str)
                    and re.fullmatch('[a-z0-9][a-z0-9._-]{0,63}', registered['id']) is not None,
                    'provider registration identity differs')
    release.positive(registered['revision'])
    release.require(isinstance(registered['configuration_digest'], str)
                    and registered['configuration_digest'].startswith('sha256:'), 'registration digest differs')
    digest(registered['configuration_digest'][7:])
    created, expires = instant(review['created_at']), instant(review['expires_at'])
    verified = instant(review['provider_identity_verified_at'])
    now = dt.datetime.now(dt.timezone.utc)
    release.require(instant(boundary['created_at']) <= created <= now < expires
                    and dt.timedelta(seconds=1) <= expires - created <= dt.timedelta(minutes=15)
                    and verified <= created and now - verified <= dt.timedelta(minutes=15),
                    'review or provider account evidence expired')
    # Semantic reviewed fields remain byte-for-byte values. Only the signing
    # invocation identity is filled by the protected producer, never the caller.
    value['schema'] = AUTHORIZATION
    review.update(approval_source_sha=environment['GITHUB_SHA'], approval_run_id=run_id, approval_run_attempt=attempt)
    encoded = release.encode(value)
    release.require(len(encoded) <= 65536, 'authorization exceeds bound')
    write_exclusive(output, encoded)
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-sha', required=True)
    parser.add_argument('--release-tag', required=True)
    options = vars(parser.parse_args(argv))
    try:
        produce(reviewed_payload=os.environ['MARTY_MANAGED_AUTH_REVIEW'],
                reviewed_sha256=os.environ['MARTY_MANAGED_AUTH_REVIEW_SHA256'], **options)
    except (OSError, ValueError, TypeError, KeyError, OverflowError):
        parser.exit(1, 'Managed authentication approval refused; preserve reviewed evidence.\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
