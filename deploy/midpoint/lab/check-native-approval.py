#!/usr/bin/env python3
"""Qualify native assignment decisions against independent readbacks."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import NamedTuple
import runpy
import time
import uuid

probe = runpy.run_path(str(Path(__file__).with_name("check-governance.py")))
check = probe["check"]
one_or_many = probe["one_or_many"]
PREFIX = "d7c34be9-e75c-4b58-9cea-022276a4bb3"
CASE_ROLE, GATE, ORG, INVITEE, REQUESTER, APPLICANT, DEFAULT_ROLE = (PREFIX + n for n in "1235789")
SUCCESSOR = PREFIX + "a"
SYSTEM = "systemConfigurations/00000000-0000-0000-0000-000000000001"
OTHER = probe["WORKFORCE"]
CONSOLE = "b5d89432-0ac7-45a5-9977-1d761ccf100"


class AssignmentChange(NamedTuple):
    person: str
    target: str
    other: str
    kind: str
    person_name: str
    target_name: str
    operation: str = "delete"
    requester: str = REQUESTER
    approver: str = GATE
    expires: int | None = None


SELF_SERVICE = CONSOLE + "9"
ROLE = AssignmentChange(CONSOLE + "5", CONSOLE + "2", CONSOLE + "3", "RoleType",
               "marty-lab-academy-visible-member", "marty-compliance-profile-reader")

INVITATION = AssignmentChange(INVITEE, ORG, OTHER, "OrgType", "marty-lab-invitee",
                              "marty-lab-governed-org", operation="add", approver=INVITEE)
CATALOG = "b5d89432-0ac7-45a5-9977-1d761ccf1014"
TRANSPORT = "b5d89432-0ac7-45a5-9977-1d761ccf1013"
TRUST = ROLE._replace(target="b5d89432-0ac7-45a5-9977-1d761ccf1015", target_name="marty-trust-profile-reader")
TEMPLATE = ROLE._replace(target="b5d89432-0ac7-45a5-9977-1d761ccf1016", target_name="marty-credential-template-reader")
EDITOR = ROLE._replace(target="b5d89432-0ac7-45a5-9977-1d761ccf1017", target_name="marty-credential-template-editor")
POLICY = ROLE._replace(target="b5d89432-0ac7-45a5-9977-1d761ccf1019", target_name="marty-presentation-policy-reviewer")
DEPLOYMENT = ROLE._replace(target="b5d89432-0ac7-45a5-9977-1d761ccf1020", target_name="marty-deployment-profile-reviewer")
AGENT = ROLE._replace(target="b5d89432-0ac7-45a5-9977-1d761ccf1021", target_name="marty-agent-inventory-reviewer")
NOMINATED = (EDITOR, POLICY, DEPLOYMENT, AGENT)
READERS = (ROLE, TRUST, TEMPLATE)
READER_GRANTS = tuple(role._replace(operation="add", requester=role.person) for role in READERS)
BOOTSTRAP = ROLE._replace(operation="add", target="b5d89432-0ac7-45a5-9977-1d761ccf1010",
                               target_name="marty-tenant-bootstrap")


def post(credentials, path, payload):
    return probe["request"](*credentials, path, payload, method="POST")


def check_expiry(value, scope):
    activation = value.get("activation", {})
    until = datetime.fromisoformat(activation.get("validTo", "").replace("Z", "+00:00"))
    check(until.tzinfo and until.timestamp() == scope.expires
          and not activation.get("administrativeStatus") and not activation.get("validFrom"),
          "native nomination changed its reviewed validity")


def links(credentials, scope, default_role=DEFAULT_ROLE, *, expired=False):
    obj = probe["get_object"](credentials, "users", scope.person, "user")
    assignments = one_or_many(obj["assignment"])
    targets = {}
    for item in assignments:
        target = item["targetRef"]["oid"]
        aid = item["@id"]
        check(type(aid) is int and aid > 0 and aid not in targets.values() and target not in targets,
              "ambiguous synthetic assignment")
        if scope.expires and target == scope.target:
            check_expiry(item, scope)
        targets[target] = aid
    effective = set()
    for ref in one_or_many(obj["roleMembershipRef"]):
        if ref.get("type") in ("OrgType", "c:OrgType", "RoleType", "c:RoleType"):
            check(ref["oid"] not in effective and ref.get("relation") in (None, "default", "org:default"),
                  "ambiguous or nonordinary effective membership")
            effective.add(ref["oid"])
    parents = {ref["oid"] for ref in one_or_many(obj["parentOrgRef"])}
    inherited = {default_role} if ORG in targets else set()
    expected = set(targets) | inherited
    if expired:
        expected.remove(scope.target)
    check(effective == expected and parents == set(targets) & {ORG, probe["ACADEMY"], OTHER},
          "assignment/effective links differ")
    return targets


def check_case_delta(case, assignment_id, scope):
    # The case must describe one exact direct change, not an arbitrary
    # change to the person or a separate organization's assignment.
    check(case.get("requestorRef", {}).get("oid") == scope.requester,
          "unexpected native request principal")
    context = case.get("approvalContext", {})
    deltas = context.get("deltasToApprove", {})
    check(set(deltas) == {"focusPrimaryDelta"}, "unexpected additional case deltas")
    delta = deltas["focusPrimaryDelta"]
    check(delta.get("oid") == scope.person and delta.get("changeType") == "modify"
          and delta.get("objectType") in ("c:UserType", "UserType"),
          "unexpected primary case delta")
    items = one_or_many(delta["itemDelta"])
    check(len(items) == 1, "unexpected multiple case item deltas")
    item = items[0]
    check(item.get("modificationType") == scope.operation
          and item.get("path") in ("assignment", "c:assignment"),
          "case assignment operation mismatch")
    values = one_or_many(item["value"])
    check(len(values) == 1, "unexpected multiple assignment values")
    value = values[0]
    if scope.expires:
        check_expiry(value, scope)
    ref = value.get("targetRef")
    if scope.operation == "delete":
        check(value.get("@id") == assignment_id, "case assignment identifier mismatch")
    else:
        check(assignment_id is None and isinstance(ref, dict), "grant must name the exact target")
    if ref is not None:
        check(ref.get("oid") == scope.target and ref.get("type") in (scope.kind, "c:" + scope.kind)
              and ref.get("relation") in (None, "default", "org:default"),
              "case assignment target mismatch")


def open_items(admin, assignment_id, scope):
    def verify(case):
        check(case["targetRef"]["oid"] == scope.target, "unexpected native approval target")
        check_case_delta(case, assignment_id, scope)

    return pending_items(admin, scope.person, scope.approver, verify)


def pending_items(admin, subject, approver, verify):
    status, data = post(admin, "cases/search", {"query": {"filter": {
        "text": f"objectRef matches (oid = '{subject}') AND state = 'open'"
    }}})
    check(status == 200, f"native case search HTTP {status}")
    result = json.loads(data)["object"].get("object", [])
    items = []
    for case in one_or_many(result):
        if not case.get("workItem"):
            continue
        check(case["objectRef"]["oid"] == subject, "unexpected native approval subject")
        cid = str(uuid.UUID(case["oid"]))
        verify(case)
        for item in one_or_many(case["workItem"]):
            if item.get("closeTimestamp"):
                continue
            assignees = {ref["oid"] for ref in one_or_many(item["assigneeRef"])}
            check(assignees == {approver}, "unexpected approval assignee")
            wid = item["@id"]
            check(type(wid) is int and wid > 0, "invalid work item identifier")
            items.append((cid, wid))
    return items


def wait_pending(admin, original, scope):
    for _ in range(30):
        check(links(admin, scope) == original, "native change committed before a decision")
        items = open_items(admin, original.get(scope.target), scope)
        if items:
            check(len(items) == 1, "ambiguous native approval work items")
            return items[0]
        time.sleep(1)
    raise SystemExit("FAIL: native change did not create a pending case")


def complete(credentials, item, outcome):
    cid, wid = item
    status, _ = post(credentials, f"cases/{cid}/workItems/{wid}/complete", {
        "output": {"@type": "c:AbstractWorkItemOutputType", "outcome": "http://midpoint.evolveum.com/xml/ns/public/model/approval/outcome#" + outcome}
    })
    return status


def install_policy(admin, scope):
    # The lab's exact synthetic focus and target only. Do not import this policy
    # into a shared system. Unlike role-local rules, a global rule is evaluated
    # at each matching operation.
    delta = {"objectModification": {"itemDelta": {
        "modificationType": "add", "path": "globalPolicyRule",
        "value": {
            "name": "marty-lab-hold-" + scope.kind + "-" + scope.operation + "-" + scope.person_name + "-" + scope.target_name,
            "policyConstraints": {"assignment": {"operation": scope.operation, "scope": "any"}},
            "policyActions": {"approval": {"approvalSchema": {"stage": {
                "name": "Disposable fence checkpoint",
                "approverRef": {"oid": scope.approver, "type": "c:UserType"},
                "outcomeIfNoApprovers": "reject"
            }}}},
            "focusSelector": {"type": "c:UserType",
                              "filter": {"text": f"name = '{scope.person_name}'"}},
            "targetSelector": {"type": "c:" + scope.kind,
                               "filter": {"text": f"name = '{scope.target_name}'"}}
        }
    }}}
    status, _ = probe["request"](*admin, SYSTEM, delta)
    check(status == 204, f"global policy configuration HTTP {status}")
    print("PASS: installed narrowly scoped synthetic global policy")


def assignment_change(target, kind="OrgType", assignment_id=None):
    value = {} if assignment_id is None else {"@id": assignment_id}
    value["targetRef"] = {"oid": target, "type": "c:" + kind, "relation": "org:default"}
    return {"objectModification": {"itemDelta": {
        "modificationType": "add" if assignment_id is None else "delete", "path": "assignment", "value": value
    }}}


def configure_default(admin, observer, target=DEFAULT_ROLE):
    # midPoint derives the default from ordinary membership and retracts it on exit.
    inducement = {"targetRef": {"oid": target, "type": "c:RoleType"},
                  "focusType": "c:UserType", "orderConstraint": {"order": 1, "relation": "org:default"}}
    delta = {"objectModification": {"itemDelta": {
        "modificationType": "replace", "path": "inducement", "value": inducement
    }}}
    status, _ = probe["request"](*admin, "orgs/" + ORG, delta)
    check(status == 204, f"default role configuration HTTP {status}")
    org = probe["get_object"](observer, "orgs", ORG, "org")
    role = probe["get_object"](observer, "roles", target, "role")
    defaults = one_or_many(org.get("inducement"))
    check(len(defaults) == 1, "expected one organization default")
    rule = defaults[0]
    order = one_or_many(rule["orderConstraint"])
    check(rule["targetRef"]["oid"] == target
          and rule["targetRef"].get("type") in ("RoleType", "c:RoleType")
          and rule["targetRef"].get("relation") in (None, "default", "org:default")
          and rule["focusType"] == "c:UserType" and len(order) == 1
          and order[0]["order"] == 1 and order[0]["relation"] == "org:default"
          and [r["oid"] for r in one_or_many(role.get("parentOrgRef"))] == [ORG],
          "observer cannot verify the organization default")
    print("PASS: observer confirmed the first-order user default and its tenant")


def invitation_notifications(admin):
    # Keep the registration handler and its loopback mail sink in place.
    notifier = {"name": "marty-lab-assignee", "category": "workItemAllocationEvent",
                "operation": "add", "transport": "mail"}
    delta = {"objectModification": {"itemDelta": {
        "modificationType": "add", "path": "notificationConfiguration/handler",
        "value": {"simpleWorkflowNotifier": notifier}
    }}}
    status, _ = probe["request"](*admin, SYSTEM, delta)
    check(status == 204, f"disposable work item notification configuration HTTP {status}")


def recompute(admin, scope, task_id):
    objects = {"type": "c:UserType", "query": {"filter": {"text": f"name = '{scope.person_name}'"}}}
    task = {"oid": task_id, "name": "marty-lab-recompute-" + scope.person_name,
            "ownerRef": {"type": "c:UserType", "oid": "00000000-0000-0000-0000-000000000002"},
            "executionState": "runnable", "activity": {"work": {"recomputation": {"objects": objects}}}}
    status, _ = post(admin, "tasks", {"task": task})
    check(status in (201, 202), f"scoped recomputation HTTP {status}")
    for _ in range(60):
        current = probe["get_object"](admin, "tasks", task_id, "task")
        if current.get("executionState") == "closed":
            check(current.get("resultStatus") == "success", "native recomputation did not succeed")
            break
        time.sleep(1)
    else:
        raise SystemExit("FAIL: scoped recomputation timeout")


def replace_default(admin, observer):
    original = links(observer, INVITATION)
    configure_default(admin, observer, SUCCESSOR)
    recompute(admin, INVITATION, PREFIX + "b")
    check(links(observer, INVITATION, SUCCESSOR) == original, "recomputation changed direct assignments")
    print("PASS: native recomputation replaced the default and preserved all direct assignments")


def self_service(applicant, member):
    # The unfiltered catalog query must still exclude other organizations,
    # including one to which this user has an unrelated membership.
    status, body = post(applicant, "orgs/search", {"query": {"paging": {"maxSize": 30}}})
    check(status == 200, f"applicant catalog HTTP {status}")
    orgs = one_or_many(json.loads(body)["object"].get("object", []))
    check([org["oid"] for org in orgs] == [ORG] and "name" in orgs[0]
          and orgs[0].get("requestable") is True, "unexpected request catalog")
    probe["denied"](applicant, "orgs/" + OTHER)
    preference = {"objectModification": {"itemDelta": {
        "modificationType": "replace", "path": "preferredLanguage", "value": "en"
    }}}
    probe["denied"](applicant, "users/" + probe["EXCLUSIVE"], preference)
    status, _ = probe["request"](*applicant, "users/" + member, preference)
    check(status == 204, f"native profile preference HTTP {status}")
    profile = probe["get_object"](applicant, "users", member, "user")
    check(profile.get("preferredLanguage") == "en" and "credentials" not in profile,
          "native profile preference readback")
    print("PASS: scoped native organization discovery and self-service profile")


def prepare_catalog(admin, manager, reader, outsider, other_id):
    path = "users/" + ROLE.person
    template = Path(__file__).resolve().parents[1] / "governance" / "07-reader-approval.json"
    rule = json.loads(template.read_text().replace("00000000-0000-0000-0000-000000000000", GATE))
    status, _ = probe["request"](*admin, SYSTEM, rule)
    check(status == 204, f"reader approval configuration HTTP {status}")
    for user, role in ((ROLE.person, TRANSPORT), (ROLE.person, CATALOG), (other_id, CATALOG)):
        status, _ = probe["request"](*admin, "users/" + user, assignment_change(role, "RoleType"))
        check(status == 204, f"request catalog fixture HTTP {status}")
    def deny(label, account, url, change=None):
        status, _ = probe["request"](*account, url, change)
        check(status in (403, 404), f"{label} expected explicit denial, got HTTP {status}")

    for grant in READER_GRANTS:
        delta = assignment_change(grant.target, "RoleType")
        deny("unavailable role", reader, path, delta)
        status, _ = probe["request"](*admin, "roles/" + grant.target, {
            "objectModification": {"itemDelta": {
                "modificationType": "replace", "path": "requestable", "value": True
            }}
        })
        check(status == 204, f"enable reviewed role HTTP {status}")
        deny("manager assignment", manager, path, delta)
        deny("nonmember request", outsider, "users/" + other_id, delta)
    deny("bootstrap visibility", reader, "roles/" + BOOTSTRAP.target)
    for role in NOMINATED:
        deny("nominated role visibility", reader, "roles/" + role.target)
        deny("self-nomination", reader, path, assignment_change(role.target, "RoleType"))
    status, data = post(reader, "roles/search", {"query": {"paging": {"maxSize": 30}}})
    check(status == 200, f"application catalog HTTP {status}")
    roles = one_or_many(json.loads(data)["object"].get("object", []))
    check(sorted(r["oid"] for r in roles) == sorted(g.target for g in READER_GRANTS)
          and all(r.get("requestable") is True for r in roles), "application catalog scope mismatch")
    check(all("parentOrgRef" not in r and "authorization" not in r for r in roles),
          "catalog search exposed underlying role details")
    print("PASS: all readers disabled by default, only the eligible member can request access")


def qualify(admin, reviewer, gate, requester, scope, observer, submit_in_console=None, retained=()):
    self_request = scope in READER_GRANTS
    # The second editor nomination reuses the original, independently reviewed rule.
    if not self_request and not scope.expires:
        install_policy(admin, scope)
    path = f"users/{scope.person}"
    original = links(admin, scope)
    expected_targets = {scope.target, scope.other}
    if scope.kind == "RoleType":
        expected_targets.update([probe["ACADEMY"], probe["WORKFORCE"]])
    else:
        expected_targets.update({CASE_ROLE} if scope == INVITATION else {APPLICANT, SELF_SERVICE})
    if self_request or retained:
        expected_targets.update({CATALOG, TRANSPORT})
        expected_targets.update(role.target for role in retained)
    if scope.operation == "add":
        expected_targets.remove(scope.target)
    check(set(original) == expected_targets, "unexpected governed member fixture")
    delta = assignment_change(scope.target, scope.kind, original.get(scope.target))
    if scope.expires:
        check(scope == EDITOR._replace(operation="add", expires=scope.expires), "unexpected timed target")
        until = datetime.fromtimestamp(scope.expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        delta["objectModification"]["itemDelta"]["value"]["activation"] = {"validTo": until}
    forbidden = assignment_change(scope.other, scope.kind, original[scope.other])
    exclusive = probe["get_object"](admin, "users", probe["EXCLUSIVE"], "user")
    exclusive_assignments = one_or_many(exclusive["assignment"])
    check(len(exclusive_assignments) == 1, "unexpected unrelated user fixture")
    denied_changes = [
        (path + "?options=raw", delta),
        (path + "?options=raw", forbidden),
        (f'users/{probe["EXCLUSIVE"]}?options=raw', assignment_change(OTHER, assignment_id=exclusive_assignments[0]["@id"])),
        (path, {"objectModification": {"itemDelta": [
            delta["objectModification"]["itemDelta"],
            forbidden["objectModification"]["itemDelta"],
        ]}}),
        (path, forbidden),
        (f'users/{probe["EXCLUSIVE"]}', assignment_change(OTHER, assignment_id=exclusive_assignments[0]["@id"])),
        (path, {"objectModification": {"itemDelta": {
            "modificationType": "replace", "path": "fullName", "value": "UNEXPECTED"
        }}}),
        (path, {"objectModification": {"itemDelta": {
            "modificationType": "add", "path": "assignment",
            "value": {"targetRef": {"oid": probe["ACADEMY"], "type": "c:OrgType"}}
        }}}),
    ]
    if scope.operation == "add":
        denied_changes.extend([
            (f'users/{probe["EXCLUSIVE"]}', delta),
            (path, assignment_change(DEFAULT_ROLE if scope.kind == "OrgType" else CONSOLE + "1", "RoleType")),
        ])
    if scope.expires:
        override = assignment_change(scope.target, scope.kind)
        override["objectModification"]["itemDelta"]["value"]["activation"] = {"administrativeStatus": "enabled"}
        denied_changes.append((path, override))
    if self_request:
        denied_changes.append((path, assignment_change(BOOTSTRAP.target, "RoleType")))
        elevated = assignment_change(scope.target, scope.kind)
        elevated["objectModification"]["itemDelta"]["value"]["targetRef"]["relation"] = "org:owner"
        denied_changes.append((path, elevated))
    if scope.kind == "OrgType" and scope.operation == "add":
        manager = assignment_change(ORG)
        manager["objectModification"]["itemDelta"]["value"]["targetRef"]["relation"] = "org:manager"
        denied_changes.append((path, manager))
    for index, (subject_path, change) in enumerate(denied_changes):
        status, _ = probe["request"](*requester, subject_path, change)
        check(status in (403, 404), f"assignment exclusion {index} expected denial, got HTTP {status}")
    check(links(admin, scope) == original and not open_items(admin, original.get(scope.target), scope),
          "out-of-scope requester changed state")
    check(probe["get_object"](admin, "users", probe["EXCLUSIVE"], "user") == exclusive,
          "unrelated user changed")
    print("PASS: requester target, subject, field, add, mixed and raw-mode restrictions")
    remaining = {k: v for k, v in original.items() if k != scope.target}
    for outcome, expected in (("reject", original), ("approve", remaining)):
        if submit_in_console and outcome == "approve":
            submit_in_console()
        else:
            status, _ = probe["request"](*requester, path, delta)
            check(status in (200, 204), f"native {scope.kind} {scope.operation} request HTTP {status}")
        item = wait_pending(admin, original, scope)
        if scope == BOOTSTRAP or self_request or retained:
            check(links(observer, scope) == original, "pending role was already effective")
        # Confirm the direct case shape while the work item is still pending.
        case = probe["get_object"](admin, "cases", item[0], "case")
        version = case.get("version")
        check(isinstance(version, str) and 0 < len(version) <= 128
              and all(33 <= ord(char) <= 126 for char in version), "case version missing or invalid")
        check(case.get("state") == "open" and case["objectRef"]["oid"] == scope.person
              and case["targetRef"]["oid"] == scope.target, "direct case target or state mismatch")
        check_case_delta(case, original.get(scope.target), scope)
        pending = [work for work in one_or_many(case["workItem"]) if work.get("closeTimestamp") is None]
        check(len(pending) == 1 and pending[0]["@id"] == item[1]
              and pending[0].get("output") is None
              and len(one_or_many(pending[0]["assigneeRef"])) == 1
              and pending[0]["assigneeRef"] is not None
              and one_or_many(pending[0]["assigneeRef"])[0]["oid"] == scope.approver,
              "direct case pending work item mismatch")
        print("PASS: direct native case read, version, exact delta and gate work item correlated")
        status = complete(reviewer, item, "approve")
        check(status in (403, 404), f"unassigned reviewer decision HTTP {status}")
        if scope == INVITATION or self_request or retained:
            check(complete(requester, item, "approve") in (403, 404),
                  "a requester cannot decide the work item")
        check(links(admin, scope) == original and open_items(admin, original.get(scope.target), scope) == [item],
              "unauthorized decision changed state")
        probe["denied"](gate, path, delta)
        status = complete(gate, item, outcome)
        check(status == 204, f"native {outcome} decision HTTP {status}")
        for _ in range(30):
            actual = links(admin, scope)
            if scope.operation == "add" and outcome == "approve":
                # The server assigns a new container ID. All other IDs are immutable.
                expected = {**original, scope.target: actual.get(scope.target)}
            if actual == expected and not open_items(admin, original.get(scope.target), scope):
                break
            time.sleep(1)
        else:
            print(f"Diagnostic: expected links match={links(admin, scope) == expected}; open work items={len(open_items(admin, original.get(scope.target), scope))}")
            raise SystemExit(f"FAIL: native {outcome} did not converge")
        # A fresh read of a completed case must distinguish it from pending work
        # after a lost response. A second decision must not change its outcome.
        closed = probe["get_object"](admin, "cases", item[0], "case")
        check(closed.get("state") == "closed" and closed.get("version") != version,
              f"native {outcome} case did not close or advance version")
        work = [w for w in one_or_many(closed["workItem"]) if w["@id"] == item[1]]
        check(len(work) == 1 and work[0].get("closeTimestamp") and
              work[0].get("output", {}).get("outcome", "").endswith("#" + outcome),
              "closed work item did not retain its decision")
        status = complete(gate, item, "reject" if outcome == "approve" else "approve")
        current = probe["get_object"](admin, "cases", item[0], "case")
        check(current == closed and links(admin, scope) == expected and not open_items(admin, original.get(scope.target), scope),
              "replayed decision changed membership or case")
        check(links(observer, scope) == expected,
              "read-only observer cannot confirm exact links after native decision")
        change = "invitation" if scope == INVITATION else f"{scope.target_name} {scope.operation}"
        print(f"PASS: native {change} {outcome} preserved expected links and decision on replay (HTTP {status})")
