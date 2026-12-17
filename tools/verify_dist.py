"""Inspect trusted local vdbcheck distributions, then install each in a new venv."""
import argparse
import csv
import email
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "src" / "vdbcheck"
WIN = os.name == "nt"

def need(ok, msg):
    if not ok:
        raise SystemExit("STOP: " + msg)

def run(*args, cwd):
    subprocess.run([str(a) for a in args], check=True, cwd=cwd)

def inspect_package(archive, whl, version):
    folder = "vdbcheck-" + version
    with zipfile.ZipFile(archive) if whl else tarfile.open(archive, "r:gz") as z:
        if whl:
            files = {n: z.read(n) for n in z.namelist() if not n.endswith("/")}
        else:
            files = {e.name: z.extractfile(e).read() for e in z if e.isfile()}
    for n in files:
        need(not n.endswith((".bak", ".pyc", "/run.json", "/.env")), "unwanted file " + n)
    prefix = folder + ".dist-info/" if whl else folder + "/"
    licensekey = prefix + ("licenses/" if whl else "") + "LICENSE"
    norm = lambda data: data.replace(b"\r\n", b"\n")
    need(norm(files[licensekey]) == norm((ROOT / "LICENSE").read_bytes()), "LICENSE mismatch")
    metadata = email.message_from_bytes(files[prefix + ("METADATA" if whl else "PKG-INFO")])
    need(metadata["License-Expression"] == "MIT" and "LICENSE" in metadata.get_all("License-File", []),
         "missing SPDX expression or license file metadata")
    need(metadata["Name"] == "vdbcheck" and metadata["Version"] == version, "name or version mismatch")
    for path in PKG.iterdir():
        if path.suffix in {".json", ".py"}:
            key = ("" if whl else prefix + "src/") + "vdbcheck/" + path.name
            need(norm(files[key]) == norm(path.read_bytes()), "source mismatch " + key)
    if not whl:
        for extra in ("README.md", "tools/check_release.py", "tools/verify_dist.py", "examples/order_e01.json"):
            need(norm(files[prefix + extra]) == norm((ROOT / extra).read_bytes()), "mismatch " + extra)
    print("Package contents and MIT metadata OK", archive.name, flush=True)

def exercise(archive, where, offline, out):
    env = where / "env"
    run(sys.executable, "-I", "-m", "venv", env, cwd=where)
    bin_dir = env / ("Scripts" if WIN else "bin")
    py = bin_dir / ("python.exe" if WIN else "python")
    cli = bin_dir / ("vdbcheck.exe" if WIN else "vdbcheck")
    install = [py, "-I", "-m", "pip", "--disable-pip-version-check", "install", "--no-deps", "--no-cache-dir"]
    if archive.suffix == ".whl":
        install.append("--no-index")
    elif offline:
        # Requires setuptools and wheel already installed in the invoking interpreter.
        run(sys.executable, "-I", "-m", "pip", "--disable-pip-version-check", "wheel", "--no-index",
            "--no-cache-dir", "--no-deps", "--no-build-isolation", "-w", where, archive, cwd=where)
        archive, = where.glob("*.whl")
        install.append("--no-index")
    run(*install, archive, cwd=where)
    run(py, "-I", ROOT / "tools/check_release.py", out, cwd=where)
    ids = {row["run_id"] for row in csv.DictReader((out / "checks.csv").open(encoding="utf-8"))}
    need(len(ids) == 10, "expected ten unique check IDs")
    path = where / "run.json"
    for label, code in (("pass", 0), ("fail", 1), ("restore", 0)):
        args = [cli, "--out", path]
        if code:
            args.extend(["--fixture", ROOT / "examples/order_e01.json"])
        result = subprocess.run(args, cwd=where, capture_output=True, text=True)
        need(result.returncode == code and path.is_file(), label + " exit or output error " + result.stderr)
        data = json.loads(path.read_bytes())
        key = data.get("run_id")
        need(key and key not in ids and key in result.stdout, "stale CLI report")
        ids.add(key)
        need(data["status"] == ("FAIL" if code else "PASS"), "unexpected verdict")
        if code:
            err = data["failure"]
            need(err["event_id"] == "e01" and err["hand_expected_ids"] == [13,11]
                 and err["oracle_ids"] == err["returned_ids"] == [11,13], "wrong e01 evidence")
        else:
            for mode in data["modes"]:
                rows = {r["event_id"]: r["returned_ids"] for r in mode["rows"]}
                need([rows[k] for k in ("e07","e09","e12","e13")] == [[11,13],[13],[],[]], "wrong trace")
        (out / ("cli-" + label + ".json")).write_bytes(path.read_bytes())
    print("Installed CLI: PASS 0 -> FAIL 1 at e01 -> PASS 0", flush=True)
    return ids

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dist", type=Path)
    p.add_argument("output", type=Path, help="New directory for evidence")
    p.add_argument("--offline", action="store_true", help="Use local build tools to rebuild the sdist")
    args = p.parse_args()
    dist, out = args.dist.resolve(), args.output.resolve()
    need(sys.version_info >= (3,10), "Python 3.10 or newer required")
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8-sig")
    need("Copyright (c)" in license_text and "[" not in license_text and "<" not in license_text
         and "Permission is hereby granted" in license_text, "resolve the MIT license notice first")
    wheel, = dist.glob("vdbcheck-*.whl")
    source, = dist.glob("vdbcheck-*.tar.gz")
    version = wheel.name.split("-")[1]
    need(wheel.name == f"vdbcheck-{version}-py3-none-any.whl" and source.name == f"vdbcheck-{version}.tar.gz",
         "unexpected filenames")
    out.mkdir(parents=True, exist_ok=False)
    summary = {"python":platform.python_version(), "os":platform.system(), "version":version,
               "sha256":{}, "per_archive":"10/10 expected outcomes and installed CLI 0,1,0"}
    all_ids = set()
    for kind, archive in (("wheel", wheel), ("sdist", source)):
        inspect_package(archive, kind == "wheel", version)
        summary["sha256"][archive.name] = hashlib.sha256(archive.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory(prefix="vtest-") as temp:
            ids = exercise(archive, Path(temp), args.offline, out / kind)
        need(not ids.intersection(all_ids), "run IDs reused between installs")
        all_ids.update(ids)
    (out / "summary.json").write_text(json.dumps(summary, indent=2)+"\n", encoding="utf-8")
    print("Both installations passed. Evidence:", out)

if __name__ == "__main__":
    main()
