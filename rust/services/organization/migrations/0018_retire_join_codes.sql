-- Invalidate legacy invitations without changing memberships or audit history.
DROP TABLE IF EXISTS organization_service.join_codes;
