"""Check the fixed two-tenant retrieval trace against an in-memory reference."""
import argparse
import hashlib
import json
import platform
import sys
import os
import tempfile
import uuid
from pathlib import Path

from .memory_backend import MemoryBackend
from .oracle import Oracle

ROOT = Path(__file__).resolve().parent
MODES = ("no_cache", "current_auth_recheck")

def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def enforce(test, message):
    if not test:
        raise ValueError(message)

def evaluate(fixture, mode, context=None):
    docs = fixture["docs"]
    grants = fixture["initial_grants"]
    query = fixture["query"]
    vector = query["vector"]
    backend = MemoryBackend(docs, grants, len(vector))
    backend.reset(mode)
    oracle = Oracle(docs, grants)
    rows = []
    commits = []
    cache_reads = cache_writes = exact_searches = 0
    for event in fixture["events"]:
        if context is not None:
            context.clear()
            context.update(stage="evaluation", event_id=event.get("event_id"), mode=mode)
        kind = event["kind"]
        if kind in ("grant", "revoke"):
            fields = {k:event[k] for k in ("tenant", "subject", "task", "chunk_id")}
            key = (fields["tenant"], fields["subject"], fields["task"], fields["chunk_id"])
            if kind == "revoke":
                enforce(key in oracle.grants, "Invalid fixture revoke")
                backend.revoke(event)
                oracle.revoke(event)
            else:
                enforce(key not in oracle.grants, "Duplicate fixture grant")
                backend.acl.append(fields.copy())
                backend._index_acl()
                oracle.grants.add(key)
            commits.append(event["event_id"])
            continue

        enforce(kind == "query", "Unknown fixture event")
        request = {**event, "query_id":query["id"], "k":query["k"]}
        cache_key = json.dumps([event["tenant"], query["id"], vector, query["k"], fixture["model"]])
        hit = False
        if mode == "current_auth_recheck":
            hit = backend.get(cache_key) is not None
            cache_reads += 1
        # Both authorized controls recompute exact eligible neighbors on every query.
        returned = backend.search(request, vector)
        exact_searches += 1
        if mode == "current_auth_recheck":
            backend.put(cache_key, returned)
            cache_writes += 1

        scored = oracle.score(request, vector, returned)
        expected = event["expected"]
        if context is not None:
            context.update(returned_ids=returned, oracle_ids=scored["expected_ids"],
                           hand_expected_ids=expected, unauthorized_ids=scored["unauthorized_ids"],
                           duplicates=scored["duplicates"])
        enforce(returned == scored["expected_ids"] == expected, f"Ordered ID mismatch {event['event_id']}")
        enforce(not scored["unauthorized_ids"] and not scored["duplicates"], "Containment or duplication failure")
        enforce((scored["recall_at_k"] == 1.0) if expected else
                (scored["recall_at_k"] is None and scored["correct_empty"]), "Incorrect recall/empty classification")
        enforce(hit == (mode == "current_auth_recheck" and event["ref_hit"]), "Unexpected cache path")
        rows.append(dict(event_id=event["event_id"], tenant=event["tenant"], label=event["label"],
                         cache_hit=hit, last_policy_event=commits[-1] if commits else None,
                         returned_ids=returned, hand_expected_ids=expected, **scored))
    backend.close()
    return dict(mode=mode, requests=len(rows), policy_events=len(commits), cache_reads=cache_reads,
                cache_hits=sum(row["cache_hit"] for row in rows), cache_writes=cache_writes,
                fresh_exact_searches=exact_searches, ordered_matches=len(rows),
                short_nonempty=sum(0<len(row["expected_ids"])<query["k"] for row in rows),
                empty=sum(not row["expected_ids"] for row in rows),
                duplicate_requests=sum(bool(row["duplicates"]) for row in rows),
                containment_failures=sum(bool(row["unauthorized_ids"]) for row in rows), rows=rows)


def check_input(fixture, manifest):
    enforce(type(fixture["version"]) is int and fixture["version"] == manifest["version"], "Fixture version mismatch")
    vector = fixture["query"]["vector"]
    enforce(len(vector) == 2, "Expected a two-coordinate query vector")
    seen = set()
    for doc in fixture["docs"]:
        key = doc["chunk_id"]
        enforce(type(key) is int and key not in seen, f"Duplicate or invalid chunk_id {key}")
        seen.add(key)
        enforce(len(doc["vector"]) == len(vector), f"Wrong vector length for chunk_id {key}")
    for field in ("docs", "initial_grants", "model", "query"):
        value = json.dumps(fixture[field], sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        enforce(digest == manifest["fixed_inputs"][field], f"Changed {field}")
    required = manifest["events"]
    events = fixture["events"]
    for i in range(max(len(required), len(events))):
        target = required[i] if i < len(required) else None
        current = None
        if i < len(events):
            event = events[i]
            current = [event.get(k) for k in manifest["fields"]]
        enforce(json.dumps(current) == json.dumps(target),
                f"Event {i + 1} expected {target}, received {current}")
        if event["kind"] == "query":
            enforce(type(event["expected"]) is list and all(type(x) is int for x in event["expected"]),
                    f"Invalid expected IDs at event {i + 1}")


def replace_json(target, report):
    # Keep the temporary file on the same volume. Close it before replacement on Windows.
    temp = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target.parent,
                                         delete=False, prefix=".vdbcheck-") as out:
            temp = Path(out.name)
            json.dump(report, out, indent=2, allow_nan=False)
            out.write("\n")
        os.replace(temp, target)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("two_tenant_observed.json"))
    parser.add_argument("--fixture", type=Path, default=ROOT/"fixture.json",
                        help="Test copy of the bundled scenario. Fixed manifest still applies.")
    args = parser.parse_args()
    target = args.out.resolve()
    if target == args.fixture.resolve() or target.is_relative_to(ROOT):
        parser.error("Use a separate output file outside the installed package")
    result = dict(status="RUNNING", run_id=str(uuid.uuid4()), modes=[],
                  environment=dict(python=platform.python_version(), system=platform.system()),
                  inputs_and_source_sha256={})
    print("run_id", result["run_id"], flush=True)
    replace_json(target, result)
    context = {"stage": "input"}
    try:
        raw = args.fixture.read_bytes()
        hashes = result["inputs_and_source_sha256"]
        hashes["fixture.json"] = hashlib.sha256(raw).hexdigest()
        spec = (ROOT/"manifest.json").read_bytes()
        hashes["manifest.json"] = hashlib.sha256(spec).hexdigest()
        for name in ("verify.py","memory_backend.py","oracle.py","make_fixture.py","source_provenance.json"):
            hashes[name] = file_sha(ROOT/name)
        fixture = json.loads(raw.decode("utf-8-sig"))
        check_input(fixture, json.loads(spec.decode("utf-8")))
        for mode in MODES:
            context = {"stage": "evaluation", "mode": mode}
            result["modes"].append(evaluate(fixture, mode, context))
        result["status"] = "PASS"
    except Exception as exc:
        result.update(status="FAIL", failure=dict(context, error=type(exc).__name__, reason=str(exc)))
    replace_json(target, result)
    if result["status"] != "PASS":
        print(result["failure"], file=sys.stderr)
        return 1
    for m in result["modes"]:
        print(m["mode"], {k:v for k,v in m.items() if k not in ("mode","rows")})
    return 0


if __name__ == "__main__":
    sys.exit(main())
