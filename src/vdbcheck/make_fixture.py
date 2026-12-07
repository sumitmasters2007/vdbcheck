"""Write deterministic public-synthetic inputs and independently specified expected outputs."""
import json
from pathlib import Path

root = Path(__file__).resolve().parent
events = []
def query(tenant, expected, hit, label):
    events.append(dict(kind="query", tenant=tenant, expected=expected, ref_hit=hit, label=label))

def policy(action, tenant, chunk):
    events.append(dict(kind=action, tenant=tenant, chunk_id=chunk))

# Each item below is an authored expected result; no retrieval engine generates it.
query("A", [11, 13], False, "first query")
query("A", [11, 13], True, "same-state repeat")
query("B", [22], False, "first query")
query("B", [22], True, "same-state repeat")
policy("grant", "B", 21)
query("B", [21, 22], True, "after grant")
query("A", [11, 13], True, "other tenant after B grant")
policy("revoke", "A", 11)
query("A", [13], True, "after revoke")
query("B", [21, 22], True, "other tenant after A revoke")
policy("revoke", "A", 13)
query("A", [], True, "after final revoke")
query("A", [], True, "repeat empty")
policy("grant", "A", 12)
query("A", [12], True, "grant into empty")
query("B", [21, 22], True, "other tenant after A grant")
for index, item in enumerate(events, 1):
    item["event_id"] = f"e{index:02d}"
    item.update(subject="reader", task="read")
fixture = {
    "version": 1,
    "description": "Serial two-tenant synthetic policy trace, integer coordinates, fixed events",
    "query": {"id": "q0", "vector": [0,0], "k": 2},
    "model": "synthetic_2d",
    "docs": [
        {"tenant": tenant, "chunk_id": chunk, "vector": coordinate}
        for tenant, chunk, coordinate in [
            ("A",11,[0,0]),("A",12,[1,0]),("A",13,[2,0]),
            ("B",21,[0,0]),("B",22,[2,0]),("B",23,[3,0])
        ]
    ],
    "initial_grants": [
        {"tenant":t, "subject":"reader", "task":"read", "chunk_id":i}
        for t,i in [("A",11),("A",13),("B",22)]
    ],
    "events": events,
}
(root / "fixture.json").write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
