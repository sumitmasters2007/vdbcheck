# VectorDB reference checker

Private test build 0.1.0. The `vdbcheck --out installed_run.json` command runs a bundled synthetic scenario with 12 queries, two tenants and four permission changes in each mode. Python 3.10 or later is required. The checker uses the Python standard library.

A passing run shows 12 ordered matches and zero containment failures for each of `no_cache` and `current_auth_recheck`. The recheck mode repeats the exact search even on a cache hit. The JSON includes per-query IDs, cache observations, input and source fingerprints, and the Python version. The fixture covers serial, in-memory behavior.
