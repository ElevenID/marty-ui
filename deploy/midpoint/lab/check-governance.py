#!/usr/bin/env python3
"""Fail-closed REST smoke test for the disposable loopback lab only."""

import base64
import getpass
import json
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:18080/midpoint/ws/rest/"
PREFIX = "a72e1eea-0545-4be2-a723-aad6868b689"
ACADEMY, WORKFORCE, SHARED, EXCLUSIVE = (PREFIX + n for n in "1236")
LIMIT = 256 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request_with_etag(username, password, path, payload=None, if_match=None):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {token}", "Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if if_match is not None:
        headers["If-Match"] = if_match
    req = urllib.request.Request(
        BASE + path,
        headers=headers,
        data=None if payload is None else json.dumps(payload).encode(),
        method="GET" if payload is None else "PATCH",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(req, timeout=10) as response:
            body = response.read(LIMIT + 1)
            check(len(body) <= LIMIT, "response exceeded size limit")
            return response.status, body, response.headers.get("ETag")
    except urllib.error.HTTPError as err:
        return err.code, b"", None


def request(username, password, path, payload=None):
    status, body, _ = request_with_etag(username, password, path, payload)
    return status, body


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def get_object(credentials, collection, oid, key):
    status, body = request(*credentials, f"{collection}/{oid}")
    check(status == 200, f"expected successful {key} read, got HTTP {status}")
    obj = json.loads(body)[key]
    check(obj.get("oid") == oid, "response OID mismatch")
    return obj


def denied(credentials, path, payload=None):
    status, _ = request(*credentials, path, payload)
    check(status in (403, 404), f"expected authorization denial, got HTTP {status}")


def one_or_many(value):
    # Prism JSON represents a singleton as an object, not always an array.
    if isinstance(value, dict):
        return [value]
    check(isinstance(value, list) and all(isinstance(item, dict) for item in value),
          "invalid multi-valued REST item")
    return value


def qualify(reviewer, observer):
    shared = get_object(reviewer, "users", SHARED, "user")
    check("name" in shared, "reviewer cannot read shared person's name")
    # Envelope metadata is harmless; every other unexpected field requires review.
    check(
        set(shared) <= {"oid", "@version", "@type", "@ns", "version", "name", "fullName"},
        "reviewer received fields outside its item allowlist",
    )
    denied(reviewer, f"users/{EXCLUSIVE}")
    denied(reviewer, f"orgs/{WORKFORCE}")

    for oid in (ACADEMY, WORKFORCE):
        get_object(observer, "orgs", oid, "org")
    shared = get_object(observer, "users", SHARED, "user")
    refs = {ref["oid"] for ref in one_or_many(shared.get("parentOrgRef", []))}
    check({ACADEMY, WORKFORCE} <= refs, "observer cannot see both effective org links")
    exclusive = get_object(observer, "users", EXCLUSIVE, "user")
    refs = {ref["oid"] for ref in one_or_many(exclusive.get("parentOrgRef", []))}
    check(WORKFORCE in refs and ACADEMY not in refs, "exclusive person's org links incorrect")
    # Valid mutation on synthetic data only. An unexpected success is a lab failure.
    patch = {"objectModification": {"itemDelta": {
        "modificationType": "replace", "path": "fullName", "value": "UNEXPECTED LAB WRITE"
    }}}
    denied(reviewer, f"users/{SHARED}", patch)
    denied(observer, f"users/{SHARED}", patch)
    print("PASS: scoped REST visibility, observer links and write denial")


def strong_etag(etag):
    return (
        isinstance(etag, str) and 2 <= len(etag) <= 256
        and etag[0] == etag[-1] == '"'
        and all(ord(c) == 33 or 35 <= ord(c) <= 126 for c in etag[1:-1])
    )


class MissingConditionalWriteSupport(SystemExit):
    """Only the initial fixture read may report this capability as unavailable."""


def conditional_revocation(admin):
    """Destructive to one synthetic assignment; never run on a shared system."""
    path = f"users/{SHARED}"

    def snapshot(*, initial=False):
        status, body, etag = request_with_etag(*admin, path)
        check(status == 200, f"expected shared fixture, got HTTP {status}")
        user = json.loads(body)["user"]
        check(user["oid"] == SHARED, "fixture OID mismatch")
        name = user["name"]
        check(name == "marty-lab-shared-member" or (
            isinstance(name, dict) and name.get("orig") == "marty-lab-shared-member"
        ), "not the disposable shared fixture")
        check(isinstance(user.get("version"), str) and user["version"], "missing object version")
        assignments = one_or_many(user["assignment"])
        by_target = {}
        for assignment in assignments:
            ref = assignment["targetRef"]
            check(ref["type"] in ("c:OrgType", "OrgType")
                  and ref.get("relation") in (None, "org:default", "default"),
                  "unexpected assignment type/relation")
            aid = assignment["@id"]
            check(type(aid) is int and aid > 0 and aid not in by_target.values()
                  and ref["oid"] not in by_target, "ambiguous assignment")
            by_target[ref["oid"]] = aid
        refs = {ref["oid"] for ref in one_or_many(user["parentOrgRef"])}
        check(set(by_target) == refs, "fixture assignment and organization links disagree")
        if initial and etag is None:
            check(refs == {ACADEMY, WORKFORCE}, "expected both original fixture links")
            raise MissingConditionalWriteSupport("FAIL: no ETag; direct CAS blocked (no write)")
        check(strong_etag(etag), "expected a strong ETag; CAS blocked")
        return user["version"], etag, by_target, refs

    version, etag, original, refs = snapshot(initial=True)
    check(set(original) == refs == {ACADEMY, WORKFORCE}, "expected exactly two synthetic org links")
    # Change an unrelated synthetic field to obtain an actual obsolete token.
    patch = {"objectModification": {"itemDelta": {
        "modificationType": "replace", "path": "description",
        "value": "Disposable version precondition probe"
    }}}
    status, _, _ = request_with_etag(*admin, path, patch, etag)
    check(status == 204, f"version probe failed: HTTP {status}")
    newer, current, assignments, effective = snapshot()
    check(newer != version and current != etag and assignments == original and effective == refs,
          "no distinct version/token or fixture links changed")
    delta = {"objectModification": {"itemDelta": {
        "modificationType": "delete", "path": "assignment",
        "value": {"@id": original[ACADEMY]}
    }}}
    status, _, _ = request_with_etag(*admin, path, delta, etag)
    check(status in (409, 412), f"stale token not rejected: HTTP {status}; discard lab")
    check(snapshot() == (newer, current, original, refs), "stale request changed state; discard lab")
    status, _, _ = request_with_etag(*admin, path, delta, current)
    check(status == 204, f"fresh conditional assignment delete failed: HTTP {status}")
    final_version, final_etag, remaining, effective = snapshot()
    check(final_version != newer and final_etag != current
          and remaining == {WORKFORCE: original[WORKFORCE]} and effective == {WORKFORCE},
          "assignment delta did not preserve the other org; discard lab")
    print("PASS: stale token rejected, fresh exact delete preserved Workforce (lab only)")


def main():
    if sys.argv[1:] == ["--qualify-conditional-revoke"]:
        check(input("Type DISPOSABLE to modify only the synthetic lab fixture: ") == "DISPOSABLE",
              "confirmation required")
        admin = ("administrator", getpass.getpass("Disposable lab administrator password: "))
        check(admin[1], "lab administrator password required")
        conditional_revocation(admin)
        return
    check(not sys.argv[1:], "unknown arguments")
    reviewer = ("marty-lab-academy-reviewer", getpass.getpass("Lab reviewer password: "))
    observer = ("marty-lab-lifecycle-observer", getpass.getpass("Lab observer password: "))
    check(reviewer[1] and observer[1], "both lab passwords are required")
    qualify(reviewer, observer)


if __name__ == "__main__":
    main()
