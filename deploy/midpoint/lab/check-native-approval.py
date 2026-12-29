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
GATE, ORG, MEMBER = (PREFIX + n for n in "234")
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


def open_items(admin):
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
        items = open_items(admin)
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


def qualify(admin, reviewer, gate):
    install_policy(admin)
    original = links(admin)
    check(set(original) == {ORG, OTHER}, "unexpected governed member fixture")
    delta = {"objectModification": {"itemDelta": {
        "modificationType": "delete", "path": "assignment",
        "value": {"@id": original[ORG]}
    }}}
    for outcome, expected in (("reject", original), ("approve", {OTHER: original[OTHER]})):
        status, _ = probe["request"](*admin, PATH, delta)
        check(status in (200, 204), f"native removal request HTTP {status}")
        item = wait_pending(admin, original)
        print("PASS: native assignment removal held pending separate approval")
        status = complete(reviewer, item, "approve")
        check(status in (403, 404), f"unassigned reviewer decision HTTP {status}")
        check(links(admin) == original and open_items(admin) == [item],
              "unauthorized decision changed state")
        status, _ = probe["request"](*gate, PATH, delta)
        check(status in (403, 404), f"gate credential user modification HTTP {status}")
        # This is ONLY a synthetic decision; no Marty fence is represented here.
        status = complete(gate, item, outcome)
        check(status == 204, f"native {outcome} decision HTTP {status}")
        for _ in range(30):
            actual = links(admin)
            if actual == expected and not open_items(admin):
                break
            time.sleep(1)
        else:
            raise SystemExit(f"FAIL: native {outcome} did not converge")
        print(f"PASS: native {outcome} preserved expected organization links")
