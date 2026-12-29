#!/usr/bin/env python3
"""Disposable native approval qualification, NOT a production fence integration."""

import base64
import json
from pathlib import Path
import runpy
import time
import urllib.error
import urllib.request
import uuid

probe = runpy.run_path(str(Path(__file__).with_name("check-governance.py")))
check = probe["check"]
one_or_many = probe["one_or_many"]
PREFIX = "d7c34be9-e75c-4b58-9cea-022276a4bb3"
GATE, ORG, MEMBER, REQUESTER = (PREFIX + n for n in "2347")
OTHER = probe["WORKFORCE"]
PATH = f"users/{MEMBER}"


def post(credentials, path, payload):
    # All calls use the existing loopback-only base and no redirects or proxies.
    token = base64.b64encode(":".join(credentials).encode()).decode()
    request = urllib.request.Request(
        probe["BASE"] + path,
        headers={"Authorization": "Basic " + token, "Content-Type": "application/json",
                 "Accept": "application/json"},
        data=json.dumps(payload).encode(), method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), probe["NoRedirect"]())
    try:
        with opener.open(request, timeout=30) as response:
            body = response.read(probe["LIMIT"] + 1)
            check(len(body) <= probe["LIMIT"], "case response exceeded limit")
            return response.status, body
    except urllib.error.HTTPError as error:
        return error.code, b""


def links(admin):
    obj = probe["get_object"](admin, "users", MEMBER, "user")
    assignments = one_or_many(obj["assignment"])
    targets = {}
    for item in assignments:
        target = item["targetRef"]["oid"]
        aid = item["@id"]
        check(type(aid) is int and aid > 0 and target not in targets,
              "ambiguous synthetic assignment")
        targets[target] = aid
    effective = {ref["oid"] for ref in one_or_many(obj["parentOrgRef"])}
    check(set(targets) == effective, "assignment/effective links differ")
    return targets


def check_case_delta(case, assignment_id):
    # The case must describe one exact direct deletion, not an arbitrary
    # change to the person or a separate organization's assignment.
    check(case.get("requestorRef", {}).get("oid") == REQUESTER,
          "unexpected native request principal")
    context = case.get("approvalContext", {})
    deltas = context.get("deltasToApprove", {})
    check(set(deltas) == {"focusPrimaryDelta"}, "unexpected additional case deltas")
    delta = deltas["focusPrimaryDelta"]
    check(delta.get("oid") == MEMBER and delta.get("changeType") == "modify"
          and delta.get("objectType") in ("c:UserType", "UserType"),
          "unexpected primary case delta")
    items = one_or_many(delta["itemDelta"])
    check(len(items) == 1, "unexpected multiple case item deltas")
    item = items[0]
    check(item.get("modificationType") == "delete"
          and item.get("path") in ("assignment", "c:assignment"),
          "case does not describe assignment removal")
    values = one_or_many(item["value"])
    check(len(values) == 1, "unexpected multiple assignment deletes")
    value = values[0]
    check(value.get("@id") == assignment_id, "case assignment identifier mismatch")
    ref = value.get("targetRef")
    if ref is not None:
        check(ref.get("oid") == ORG and ref.get("type") in ("OrgType", "c:OrgType")
              and ref.get("relation") in (None, "default", "org:default"),
              "case assignment target mismatch")


def open_items(admin, assignment_id):
    status, data = post(admin, "cases/search", {"query": {"filter": {
        "text": f"objectRef matches (oid = '{MEMBER}') AND state = 'open'"
    }}})
    check(status == 200, f"native case search HTTP {status}")
    result = json.loads(data)["object"].get("object", [])
    items = []
    for case in one_or_many(result):
        if not case.get("workItem"):
            continue
        check(case["objectRef"]["oid"] == MEMBER and case["targetRef"]["oid"] == ORG,
              "unexpected native approval target")
        cid = str(uuid.UUID(case["oid"]))
        check_case_delta(case, assignment_id)
        for item in one_or_many(case["workItem"]):
            if item.get("closeTimestamp"):
                continue
            assignees = {ref["oid"] for ref in one_or_many(item["assigneeRef"])}
            check(assignees == {GATE}, "unexpected approval assignee")
            wid = item["@id"]
            check(type(wid) is int and wid > 0, "invalid work item identifier")
            items.append((cid, wid))
    return items


def wait_pending(admin, original):
    for _ in range(30):
        check(links(admin) == original, "native removal committed before a decision")
        items = open_items(admin, original[ORG])
        if items:
            check(len(items) == 1, "ambiguous native approval work items")
            return items[0]
        time.sleep(1)
    raise SystemExit("FAIL: native removal did not create a pending case")


def complete(credentials, item, outcome):
    cid, wid = item
    status, _ = post(credentials, f"cases/{cid}/workItems/{wid}/complete", {
        "output": {"@type": "c:AbstractWorkItemOutputType", "outcome": "http://midpoint.evolveum.com/xml/ns/public/model/approval/outcome#" + outcome}
    })
    return status


def install_policy(admin):
    # The lab's exact synthetic focus and target only. Do not import this policy
    # into a shared system. Unlike role-local rules, a global rule is evaluated
    # at each matching operation.
    delta = {"objectModification": {"itemDelta": {
        "modificationType": "add", "path": "globalPolicyRule",
        "value": {
            "name": "marty-lab-hold-removal",
            "policyConstraints": {"assignment": {"operation": "delete", "scope": "any"}},
            "policyActions": {"approval": {"approvalSchema": {"stage": {
                "name": "Disposable fence checkpoint",
                "approverRef": {"oid": GATE, "type": "c:UserType"},
                "outcomeIfNoApprovers": "reject"
            }}}},
            "focusSelector": {"type": "c:UserType",
                              "filter": {"text": "name = 'marty-lab-governed-member'"}},
            "targetSelector": {"type": "c:OrgType",
                               "filter": {"text": "name = 'marty-lab-governed-org'"}}
        }
    }}}
    status, _ = probe["request"](*admin, "systemConfigurations/00000000-0000-0000-0000-000000000001", delta)
    check(status == 204, f"global policy configuration HTTP {status}")
    print("PASS: installed narrowly scoped synthetic global policy")


def deletion(assignment_id, target=None):
    value = {"@id": assignment_id}
    if target:
        value["targetRef"] = {"oid": target, "type": "c:OrgType", "relation": "org:default"}
    return {"objectModification": {"itemDelta": {
        "modificationType": "delete", "path": "assignment", "value": value
    }}}


def qualify(admin, reviewer, gate, requester):
    install_policy(admin)
    original = links(admin)
    check(set(original) == {ORG, OTHER}, "unexpected governed member fixture")
    delta = deletion(original[ORG], ORG)
    exclusive = probe["get_object"](admin, "users", probe["EXCLUSIVE"], "user")
    exclusive_assignments = one_or_many(exclusive["assignment"])
    check(len(exclusive_assignments) == 1, "unexpected unrelated user fixture")
    denied_changes = [
        (PATH + "?options=raw", deletion(original[ORG], ORG)),
        (PATH + "?options=raw", deletion(original[OTHER], OTHER)),
        (f'users/{probe["EXCLUSIVE"]}?options=raw', deletion(exclusive_assignments[0]["@id"], OTHER)),
        (PATH, {"objectModification": {"itemDelta": [
            deletion(original[ORG], ORG)["objectModification"]["itemDelta"],
            deletion(original[OTHER], OTHER)["objectModification"]["itemDelta"],
        ]}}),
        (PATH, deletion(original[OTHER], OTHER)),
        (f'users/{probe["EXCLUSIVE"]}', deletion(exclusive_assignments[0]["@id"], OTHER)),
        (PATH, {"objectModification": {"itemDelta": {
            "modificationType": "replace", "path": "fullName", "value": "UNEXPECTED"
        }}}),
        (PATH, {"objectModification": {"itemDelta": {
            "modificationType": "add", "path": "assignment",
            "value": {"targetRef": {"oid": probe["ACADEMY"], "type": "c:OrgType"}}
        }}}),
    ]
    for path, change in denied_changes:
        status, _ = probe["request"](*requester, path, change)
        check(status in (403, 404), f"out-of-scope requester change HTTP {status}")
        check(links(admin) == original and not open_items(admin, original[ORG]),
              "out-of-scope requester changed state")
    check(probe["get_object"](admin, "users", probe["EXCLUSIVE"], "user") == exclusive,
          "unrelated user changed")
    print("PASS: requester target, subject, field, add, mixed and raw-mode restrictions")
    for outcome, expected in (("reject", original), ("approve", {OTHER: original[OTHER]})):
        status, _ = probe["request"](*requester, PATH, delta)
        check(status in (200, 204), f"native removal request HTTP {status}")
        item = wait_pending(admin, original)
        # The production-side candidate consumes GET, not the search envelope.
        # Confirm the direct case shape while the work item is still pending.
        case = probe["get_object"](admin, "cases", item[0], "case")
        version = case.get("version")
        check(isinstance(version, str) and 0 < len(version) <= 128
              and all(33 <= ord(char) <= 126 for char in version), "case version missing or invalid")
        check(case.get("state") == "open" and case["objectRef"]["oid"] == MEMBER
              and case["targetRef"]["oid"] == ORG, "direct case target or state mismatch")
        check_case_delta(case, original[ORG])
        pending = [work for work in one_or_many(case["workItem"]) if work.get("closeTimestamp") is None]
        check(len(pending) == 1 and pending[0]["@id"] == item[1]
              and pending[0].get("output") is None
              and len(one_or_many(pending[0]["assigneeRef"])) == 1
              and pending[0]["assigneeRef"] is not None
              and one_or_many(pending[0]["assigneeRef"])[0]["oid"] == GATE,
              "direct case pending work item mismatch")
        print("PASS: direct native case read, version, exact delta and gate work item correlated")
        print("PASS: scoped requester removal held and exact case delta correlated")
        status = complete(reviewer, item, "approve")
        check(status in (403, 404), f"unassigned reviewer decision HTTP {status}")
        check(links(admin) == original and open_items(admin, original[ORG]) == [item],
              "unauthorized decision changed state")
        status, _ = probe["request"](*gate, PATH, delta)
        check(status in (403, 404), f"gate credential user modification HTTP {status}")
        # This is ONLY a synthetic decision; no Marty fence is represented here.
        status = complete(gate, item, outcome)
        check(status == 204, f"native {outcome} decision HTTP {status}")
        for _ in range(30):
            actual = links(admin)
            if actual == expected and not open_items(admin, original[ORG]):
                break
            time.sleep(1)
        else:
            print(f"Diagnostic: expected links match={links(admin) == expected}; open work items={len(open_items(admin, original[ORG]))}")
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
        check(current == closed and links(admin) == expected and not open_items(admin, original[ORG]),
              "replayed decision changed membership or case")
        print(f"PASS: native {outcome} preserved expected links and decision on replay (HTTP {status})")
