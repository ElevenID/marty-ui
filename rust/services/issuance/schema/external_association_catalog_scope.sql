-- SPDX-License-Identifier: AGPL-3.0-only
WITH scope(relation_pattern, function_pattern, extra_functions, check_collation) AS (
 SELECT '^(external_association|application_ownership|external_observation_bindings$)',
  '(external_association|application_ownership)',
  ARRAY['external_observation_lock_organization','external_observation_lock_application',
        'external_observation_lock_api_keys','bump_external_observation_revision']::text[], true
),
