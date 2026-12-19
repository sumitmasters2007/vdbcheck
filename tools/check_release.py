"""Check a locally installed candidate wheel outside the checkout, in a new directory."""
import argparse
import csv
from copy import deepcopy
import json
from pathlib import Path
import platform
import subprocess
import sys
import vdbcheck

def check(condition,message):
    if not condition:
        raise RuntimeError(message)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out",type=Path,help="New evidence directory")
    out=parser.parse_args().out.resolve()
    out.mkdir(parents=True,exist_ok=False)
    pkg=Path(vdbcheck.__file__).parent
    fixture=json.loads((pkg/"fixture.json").read_text(encoding="utf-8"))
    check((pkg/"manifest.json").is_file(),"Missing manifest")
    verdict=out/"verdict.json"
    tested=set()
    records=[]
    def run(label, fx=None):
        args=[sys.executable,"-I","-B","-m","vdbcheck.verify","--out",str(verdict)]
        if fx is not None:
            p=out/(label+".json")
            p.write_text(json.dumps(fx,indent=2),encoding="utf-8")
            args+=["--fixture",str(p)]
        cp=subprocess.run(args,cwd=out,capture_output=True,text=True,check=False)
        check(verdict.exists(),cp.stderr)
        raw=verdict.read_bytes()
        data=json.loads(raw)
        status="PASS" if fx is None else "FAIL"
        check(data.get("run_id") and data["run_id"] not in tested and data["run_id"] in cp.stdout,label+" stale run")
        check(data["status"]==status and cp.returncode==int(fx is not None),label+" incorrect status/exit")
        tested.add(data["run_id"])
        if fx is None:
            check([m["mode"] for m in data["modes"]]==["no_cache","current_auth_recheck"],"Modes")
            for m in data["modes"]:
                check([m[k] for k in ("requests","policy_events","ordered_matches","containment_failures",
                           "duplicate_requests","empty","short_nonempty","fresh_exact_searches")]==[12,4,12,0,0,2,4,12],"Metrics")
                check([r["event_id"] for r in m["rows"]]==[e["event_id"] for e in fixture["events"] if e["kind"]=="query"],"Trace")
                check(m["cache_hits"]==(0 if m["mode"]=="no_cache" else 10),"Cache")
                check(all(r["returned_ids"]==r["hand_expected_ids"]==r["expected_ids"] and not r["unauthorized_ids"]
                          and not r["duplicates"] for r in m["rows"]),"row check")
        else:
            err=data["failure"]
            check(err["stage"]==("evaluation" if label=="order_e01" else "input") and err["reason"],"bad stage")
            if label=="order_e01":
                check(err["event_id"]=="e01" and err["mode"]=="no_cache" and
                      err["returned_ids"]==err["oracle_ids"]==[11,13] and err["hand_expected_ids"]==[13,11],"missing details")
        (out/(label+"_report.json")).write_bytes(raw)
        records.append([label,data["run_id"],status,cp.returncode,data.get("failure",{}).get("reason","")])
    run("baseline")
    for label in ["order_e01","drop_e16","drop_e08","repeat_e02","swap_e03_e04","duplicate_23","dimension_11","alter_task_e12"]:
        altered=deepcopy(fixture)
        ev=altered["events"]
        if label=="order_e01": ev[0]["expected"].reverse()
        if label=="drop_e16": ev.pop()
        if label=="drop_e08": ev.pop(7)
        if label=="repeat_e02": ev.insert(1,deepcopy(ev[1]))
        if label=="swap_e03_e04": ev[2],ev[3]=ev[3],ev[2]
        if label=="duplicate_23": altered["docs"].append(deepcopy(altered["docs"][-1]))
        if label=="dimension_11": altered["docs"][0]["vector"].append(7)
        if label=="alter_task_e12": ev[11]["task"]="alternate"
        run(label,altered)
    run("recovery")
    with (out/"checks.csv").open("w",encoding="utf-8",newline="") as fp:
        w=csv.writer(fp)
        w.writerow(["case","run_id","stored","exit_code","reason"])
        w.writerows(records)
    print(platform.system(),platform.python_version(),len(records),"of 10 checks met expectations")
if __name__=="__main__":
    main()
