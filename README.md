# vdbcheck 0.1.1

When access to chunk 11 is revoked, does it disappear from the next answer?
This offline Python example checks the ordered IDs returned by an in-memory
search against a separate reference calculation and hand-written answers.

| Tenant A | Expected outcome |
| --- | --- |
| e07, before revocation | `[11, 13]` |
| e08 | Revoke access to 11 |
| e09, next query | `[13]` |
| e12 and e13, after revoking 13 too | `[]` |

At e09 a hypothetical answer of `[13, 11]` would recover the one eligible ID
while also returning a revoked ID. Inspect the whole answer, including order,
duplicates, containment and correct empty results.

## Run a pass, an intentional failure and a recovery

Use Python 3.10+ in an empty folder. Download the wheel, `order_e01.json` and
`SHA256SUMS.txt` from [the GitHub release](https://github.com/sumitmasters2007/vdbcheck/releases/tag/v0.1.1).
Compare both SHA-256 values to the matching filenames before installation.
The example needs no database, Docker, model, credentials or runtime downloads.

### Windows PowerShell

```powershell
Get-FileHash .\*.whl, .\order_e01.json -Algorithm SHA256 | Format-List
Get-Content .\SHA256SUMS.txt
```

If the hashes match, run one line at a time. Stop if the printed exit differs.

```powershell
py -3 -m venv env
.\env\Scripts\python.exe -m pip install --no-index --no-deps .\vdbcheck-0.1.1-py3-none-any.whl
$cli = ".\env\Scripts\vdbcheck.exe"
& $cli --out run.json
$LASTEXITCODE  # 0
Copy-Item run.json pass.json
& $cli --fixture order_e01.json --out run.json
$LASTEXITCODE  # 1 is expected
Copy-Item run.json fail.json
(Get-Content fail.json -Raw | ConvertFrom-Json).failure
& $cli --out run.json
$LASTEXITCODE  # 0
foreach ($file in "pass.json","fail.json","run.json") { Get-Content $file -Raw | ConvertFrom-Json | Select-Object status,run_id }
```

### Linux or macOS

Compare `sha256sum *.whl order_e01.json` (macOS: `shasum -a 256 *.whl order_e01.json`)
with `cat SHA256SUMS.txt`. On a match, run in an interactive shell.

```sh
python3 -m venv env
env/bin/python -m pip install --no-index --no-deps ./vdbcheck-0.1.1-py3-none-any.whl
env/bin/vdbcheck --out run.json
echo $?  # 0
cp run.json pass.json
env/bin/vdbcheck --fixture order_e01.json --out run.json
echo $?  # 1 is expected
cp run.json fail.json
cat fail.json
env/bin/vdbcheck --out run.json
echo $?  # 0
grep -E '"(status|run_id)"' pass.json fail.json run.json
```

### Read the JSON

The three reports should show PASS, FAIL, PASS with three distinct `run_id`
values matching the corresponding console lines. For e01 the test changes
the hand-written order to `[13, 11]`. The implementation and oracle both
return `[11, 13]`. Look under `failure` for `mode` (`no_cache`),
`event_id`, `reason`, `returned_ids`, `oracle_ids` and `hand_expected_ids`.
Each normal run has 12 queries, 4 changes, 12 ordered matches, 2 empty
answers and 0 containment failures per mode. Look under `modes[].rows`.
The first mode is `no_cache`. In `current_auth_recheck`, 10 cache hits
still lead to 12 exact searches in total. No speedup is inferred.

Use a writable, dedicated output path with an existing parent. Do not share
it between parallel processes. A successful result needs exit 0, a fresh
matching run ID and a final PASS. Invalid arguments, interrupted execution or
a write error can leave an old, absent or RUNNING report. Treat that as inconclusive.

## Scope and reproducibility

The fixed synthetic trace has six chunks, two tenants, integer 2D coordinates,
one top-2 query and sixteen serial events. The manifest checks event identity,
order and selected fields as well as fingerprints of fixed inputs. The
`--fixture` flag accepts test copies of this scenario only. There is no live
pgvector or Redis adapter, approximate index, concurrency test or production
assurance claim. See [contribution and test instructions](CONTRIBUTING.md).
Report reproducible issues with synthetic data only.

## License

[MIT](LICENSE). Keep the copyright and permission notice with redistributed copies or substantial portions.
