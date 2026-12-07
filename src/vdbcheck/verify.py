"""Run an offline fixture using two authorized controls and the November 22 in-memory search and oracle."""
import argparse
import hashlib
import json
import platform
import sys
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

def evaluate(fixture, mode):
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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("two_tenant_observed.json"))
    args = parser.parse_args()
    fixture = json.loads((ROOT/"fixture.json").read_text(encoding="utf-8"))
    modes = [evaluate(fixture, mode) for mode in MODES]
    files = ["fixture.json","verify.py","memory_backend.py","oracle.py","make_fixture.py","source_provenance.json"]
    result = dict(status="PASS", environment=dict(python=platform.python_version(), system=platform.system()),
                  inputs_and_source_sha256={file:file_sha(ROOT/file) for file in files}, modes=modes)
    args.out.write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    for m in modes:
        print(m["mode"],{k:v for k,v in m.items() if k not in ("mode","rows")})

if __name__ == "__main__":
    main()
