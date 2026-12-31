# Organization membership review

Use midPoint's request catalog and work items for invitations, requests,
approvals and revocation. A request, an invitation or a pending assignment
does not grant access. Configure the approver's organization scope in
midPoint. Keep the reviewer's account separate from the requesting user.

The [directory enrollment guide](architecture/midpoint-integration.md)
describes how reviewed assignments are projected into Marty. Check the
instance, organization, user and role identifiers before approving the
mapping. The links between Marty principals and IdP subjects remain separate.

Marty retains authorized member readback for sign-in identity review.
`GET /v1/organizations/{org_id}/members?member_id={member_id}` requires
`team:view` in that organization. Listing supports status, limit and offset.
Historical pending and invited rows are inactive. Reissue any outstanding
invitations through midPoint. Migration 0018 permanently invalidates old
join codes. It does not convert pending rows to grants or erase audit history.

SCIM is read-only for every tenant. Stop clients that provision Users or
Groups through the Gateway before upgrading. Move those assignments to
midPoint and enroll their tenants. Existing local memberships stay in place.
Readers need the same tenant's `team:view` or `role:view` permission for the
corresponding resource. There is no local join, invitation redemption or
membership approval API.
