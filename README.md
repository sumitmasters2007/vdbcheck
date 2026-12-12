# VectorDB reference checker

Private test build 0.1.0. The `vdbcheck --out installed_run.json` command runs a bundled synthetic scenario with 12 queries, two tenants and four permission changes in each mode. Python 3.10 or later is required. The checker uses the Python standard library.

A passing run shows 12 ordered matches and zero containment failures for each of `no_cache` and `current_auth_recheck`. The recheck mode repeats the exact search even on a cache hit. The JSON includes per-query IDs, cache observations, input and source fingerprints, and the Python version. The fixture covers serial, in-memory behavior.

# vdbcheck

## Overview

vdbcheck is a Python-based validation tool for evaluating vector database retrieval behavior against expected results and validation rules.

## Example

The included example demonstrates the validation workflow:

- Loading the example dataset and validation configuration.
- Evaluating retrieval results against expected results.
- Checking whether the observed results satisfy the configured validation criteria.
- Producing a validation report.

## Requirements

- Python 3.10 or later
- Project source files and included example fixtures

## Running locally without Docker

Open PowerShell in the repository root directory.

Create a virtual environment:

```powershell
py -3 -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the project:

```powershell
python -m pip install --upgrade pip
python -m pip install -e .
```

Check the command-line interface:

```powershell
vdbcheck --help
```

No Docker installation is required for this local Python workflow.

## Development status

The `release-0.1.1` branch is being prepared for review. Documentation, validation behavior, regression tests, and packaging will be reviewed before release.

py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\vdbcheck.exe --out run.json
$LASTEXITCODE
$r = Get-Content .\run.json -Raw | ConvertFrom-Json
$r.modes | Format-Table mode, requests, policy_events, ordered_matches, containment_failures