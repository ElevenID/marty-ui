# Native governance objects for development

Import the thirteen XML files in numeric order into an isolated midPoint
4.11.2 repository. Check the fixed OIDs for collisions first. Create new
objects, never overwrite existing grants. The [live lab](../lab/) imports
these same files before adding its disposable assignments. The reusable
objects contain no users or credentials. Leave the requester unassigned
and all readers non-requestable until the independent approval rule is installed.
Keep the editor and all reviewer roles non-requestable at all times.

| Object | What it enables | What to configure separately |
| --- | --- | --- |
| Marty agent | A service archetype with a native user owner relation | Assign the service to one organization and select its owner in midPoint. Never store a Marty key or a delegation grant here. |
| Organization reader | Read-only Users, Roles and Marty agents views and scoped REST reads | Assign to reviewed managers. Scope follows direct descendants of organizations they manage. Check other assigned roles for additional access. |
| Compliance Profile Reader | Fixed menu link to `/console/org/policies/compliance` | Bind to `compliance-profile:view` only. |
| Trust Profile Reader | Fixed menu link to `/console/org/trust/profiles` | Bind to `trust-profile:view` only. |
| Credential Template Reader | Fixed menu link to `/console/org/templates/credentials` | Bind to `credential-template:view` only. Viewing alone does not admit an applicant to the organization console. |
| Presentation Policy Reviewer | Fixed menu link to `/console/org/policies/presentation` | Manager nomination only. Bind to `presentation-policy:view` only. |
| Deployment Profile Reviewer | Fixed menu link to `/console/org/deploy/profiles` | Manager nomination only. Bind to `deployment-profile:view` only. This includes lanes. |
| Agent Inventory Reviewer | Fixed menu link to `/console/org/agents` | Manager nomination only. Bind to `agent-identity:view` only. Includes history and, when enabled, enrollment inspection. |
| Credential Template Editor | Separate menu to the same inventory | Manager nomination only. Bind to `credential-template:view` and `credential-template:edit` only. |
| Self service | Own profile, own language preference and the Request access wizard for ordinary organization membership | Configure the permitted request targets and approval policy separately. The role alone cannot assign a membership. |
| Tenant bootstrap | A dedicated role with no midPoint permissions | Scope to one organization and review grants through a separate approver. |
| Agent profile editor | Service details and two editable descriptive fields | Select exact service OIDs and combine with the scoped reader only for approved managers. |
| Application requester | Request a reviewed reader for yourself in the native role catalog | Set the organization and exact reader OIDs. Configure the approval rule separately. |

## Bind an agent profile

1. Use the authenticated Marty directory to verify the registration UUID,
   current tenant and original owner. Inspect the key binding separately.
   Create or select a service with the Marty agent archetype in exactly
   that organization. Enter only the reviewed **Marty registration ID** in
   the service's native `identifier`. Keep the service OID and registration
   UUID distinct. Confirm both and the tenant against the live directory.
   Leave the identifier empty if unbound. Stop on duplicates or a mismatch.
   Recheck the binding after any transfer. A name or ID alone proves no authority.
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

## Configure each reader separately for one organization

1. Replace the inert `https://console.example.invalid` origin in the reader
   XML with the trusted HTTPS origin of the Marty UI. Keep the path fixed.
   For another tenant use a distinct name and OID. Never add query parameters.
2. In midPoint assign the role to its parent organization. Verify exactly
   one ordinary organization reference. Configure the approver and test a
   rejection before granting access. A menu item alone cannot authorize a user.
3. Review the matching non-system, non-default Marty role with only the view permission listed above.
   Follow [directory enrollment](../../../docs/architecture/midpoint-integration.md)
   to bind the role, tenant and person. Keep the provider's issuer and subject
   binding independent. Use the same organization in the signed-in Marty session.
4. Check that a workforce reader can list the resource, cannot edit or activate it,
   and loses permission when the assignment is revoked. Check independently
   that a new midPoint session no longer shows the menu.

## Enable self-service application requests

The application requester is separate from the organization discovery role.
Use the stock [Request access wizard](https://docs.evolveum.com/midpoint/reference/support-4.11/admin-gui/request-access/configuration/)
and [assignment authorizations](https://docs.evolveum.com/midpoint/reference/support-4.11/security/authorization/configuration/).
Start with one isolated tenant. Keep broad end-user grants off the test accounts.

1. Configure each reader as above. Keep `requestable` false. In
   `06-application-requester.xml` replace the zero OIDs with the organization
   OID. The read and assignment selectors and the target in
   `07-reader-approval.json` must list exactly the same reviewed reader OIDs.
   Remove any unused OID from all three lists. Use unique objects and rule
   names per tenant. On an existing pilot, disable requests and resolve open
   cases before replacing an earlier reader rule. Avoid overlapping rules.
2. In the JSON replace the zero approver OID with a separate user who can
   decide only assigned work items. Never assign the requester role to this
   approver. Review existing rules and apply this addition once via native
   PATCH to `systemConfigurations/00000000-0000-0000-0000-000000000001`.
   Read back the matching target and approver before proceeding.
3. Mark only reviewed readers requestable. Assign the requester
   only to ordinary members of the reader's one direct parent organization.
   The subject must be self and the target must share that organization. Check every other role for additional grant
   authority. Test denial for a nonmember, another target and another user.
4. Open **Request access** as the member. Confirm that a pending request
   confers no access. Reject it, then approve a new request. Verify the
   exact effective assignment, the menu in a fresh session and the normal
   authenticated Gateway read. Check that editing is still denied.
   Review each request separately. With all three grants in place,
   withdraw Template Reader and Trust separately. Confirm Compliance remains readable.
5. To stop new requests, turn off requestability and remove the requester
   grant before changing the approval policy. Resolve any outstanding cases
   and revoke existing reader assignments separately. Confirm loss of access
   in both systems. No credentials, policies or profile records are copied.

## Nominate reviewers one duty at a time

Keep all reviewer OIDs out of the requester and reader approval rules.
The fixed links hold no identifiers, credentials or configuration. Set only
their trusted console origin. Scope each nomination to one direct manager,
a member of the same tenant and an exact role OID. Require an independent
approval before provisioning. Test rejection and withdrawal separately.
The reusable roles supply navigation only. The lab supplies synthetic rules.

Deployment viewing covers the tenant's profiles and lanes. Decline the
nomination if that scope is too broad. The permission cannot isolate one
environment. Policy viewing must never be used as authorization to start
verification. Route all operations through the Gateway.

Agent inventory review requires an organization with a recorded owner.
Enable the agent directory only in a reviewed environment with
`VITE_AGENT_ADMIN_ENABLED=true` and both Gateway and Organization switches
enabled. The reviewer can inspect the entire tenant. Do not grant it for
a single service review. The service owner and inventory reviewer are
independent. Neither the menu nor a service identifier authorizes a Marty
action.

## Keep template editing separate

Keep the editor OID out of the request catalog and the reader approval rule.
Use a separate, exact editor target in a manager nomination policy and require
an independent approver before any assignment. The reusable editor object
installs no grant policy. The manager and policy in the lab are synthetic.
Do not import them into another installation. Verify the direct parent,
active member, editor assignment and matching permission bundle separately.
This is a tenant-wide edit permission. It is not limited to one template or
to the fields currently displayed by the UI.

With an independent reviewer grant still present, remove the editor.
Verify that the edit menu and write access disappear. Creation, versions,
activation, deprecation, deletion, Flow creation and issuance need separate
grants. Check all effective roles before treating someone as read-only.
Removing a reader grant cannot remove viewing rights from another role,
including the applicant role.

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
