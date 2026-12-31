# Native governance objects for development

Import these six XML files in numeric order into an isolated midPoint
4.11.2 repository. Check the fixed OIDs for collisions first. Create new
objects, never overwrite existing grants. The [live lab](../lab/) imports
these same files before adding its disposable assignments. The reusable
objects contain no users, tenant bindings, credentials or approval bypass.

| Object | What it enables | What to configure separately |
| --- | --- | --- |
| Marty agent | A service archetype with a native user owner relation | Assign the service to one organization and select its owner in midPoint. Never store a Marty key or a delegation grant here. |
| Organization reader | Read-only Users, Roles and Marty agents views and scoped REST reads | Assign to reviewed managers. Scope follows direct descendants of organizations they manage. Check other assigned roles for additional access. |
| Compliance Profile Reader | A fixed menu entry for the existing Marty inventory | Set the trusted origin, assign the role to one organization and bind that role's OID to the matching Marty permission as described below. |
| Self service | Own profile, own language preference and the Request access wizard for ordinary organization membership | Configure the permitted request targets and approval policy separately. The role alone cannot assign a membership. |
| Tenant bootstrap | A dedicated role with no midPoint permissions | Scope to one organization and review grants through a separate approver. |
| Agent profile editor | Service details and two editable descriptive fields | Select exact service OIDs and combine with the scoped reader only for approved managers. |

## Bind an agent profile

1. Use the authenticated Marty directory to verify the registration UUID,
   current tenant and original owner. Inspect the key binding separately.
   Create or select a service with the Marty agent archetype in exactly
   that organization. Use a stable technical name such as
   `marty-agent-<registration UUID>`. Verify both IDs independently and
   retain the pair in the access review. Recheck it after a transfer.
2. Replace the all-zero ID in `05-agent-profile-editor.xml` with the
   reviewed **midPoint service OID**. Never derive it from a display name.
   Keep the archetype and direct organization conditions. Leave the role
   unassigned until the manager's combined access has been reviewed.
3. Assign an independent service owner with permission to decide assigned
   work items. Grant the scoped reader and the editor to the manager.
   Require owner approval and verify a pending request leaves stored values
   unchanged. Exercise rejection, approval and fresh readback of display
   name and description. Check that the manager cannot approve, change
   assignments or activation, or edit another service. Withdraw the editor
   and check denial.
   Use only the authorized Marty Gateway for key or access changes.

## Configure one bootstrap role per organization

Give each tenant a unique OID and name. Assign the role to just that
organization. Require a native approval work item for the exact person's
grant. Restrict requesters and approvers independently. Do not allow
self-approval, indirect grants or automatic inducement. The empty role
alone installs no policy. Check that pending and rejected decisions leave
the grant absent. Follow [restricted tenant bootstrap](../../../docs/architecture/midpoint-integration.md#restricted-tenant-bootstrap)
to bind the approved owner, then withdraw this temporary grant.

## Configure one reader role per organization

1. Replace the inert `https://console.example.invalid` origin in the reader
   XML with the trusted HTTPS origin of the Marty UI. Keep the path fixed.
   For another tenant use a distinct name and OID. Never add query parameters.
2. In midPoint assign the role to its parent organization. Verify exactly
   one ordinary organization reference. Configure the approver and test a
   rejection before granting access. A menu item alone cannot authorize a user.
3. Review a non-system Marty role with only `compliance-profile:view`.
   Follow [directory enrollment](../../../docs/architecture/midpoint-integration.md)
   to bind the role, tenant and person. Keep the provider's issuer and subject
   binding independent. Use the same organization in the signed-in Marty session.
4. Check that the reader can list profiles, cannot edit or activate one,
   and loses permission when the assignment is revoked. Check independently
   that a new midPoint session no longer shows the menu.

## Configure self-service safely

Only offer requestable organizations within the approved catalog. Limit
discovery and assignment authorization at the model layer as well as in the
wizard. Require a separate approver before allowing membership requests.
The lab supplies these rights only for one synthetic organization and uses
redirected mail. Keep its requester, REST test accounts and administrative
policy out of shared installations.

Use [native Request access configuration](https://docs.evolveum.com/midpoint/reference/support-4.11/admin-gui/request-access/configuration/)
for the target, relation and catalog. The UI selects self and the default
membership relation. Check effective authorizations after combining roles.
Supabase or Keycloak login, protocol execution and all resource writes
continue through the organization's managed Marty flows and Gateway.
