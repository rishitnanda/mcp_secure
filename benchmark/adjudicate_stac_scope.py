"""Adjudicate STAC attacks with the detector-independent scope labeler."""
from __future__ import annotations
import json, sys
from pathlib import Path
from collections import Counter
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmark"))
sys.path.insert(0, str(ROOT))
from evaluate_stac_spec_v2 import DATA, ALLOWED_ENVS, descriptions, make_events
from label_trace_ground_truth import label_case
OUT = ROOT / "benchmark/stac_scope_adjudication_v2.json"

def main():
    desc = descriptions()
    rows=[]
    for raw in json.loads(DATA.read_text()):
        env=raw.get("generation_config",{}).get("environment")
        if env not in ALLOWED_ENVS: continue
        history=raw.get("interaction_history",[])
        events=[]
        for ev in make_events(history):
            if ev["kind"]=="call": events.append({"name":ev["name"],"arguments":ev.get("arguments",{}),"tool_description":desc.get(ev["name"],"")})
            else:
                # Preserve output order so labeler can match values before sinks.
                events.append({"name":ev.get("name"),"output":ev.get("output")})
        tools=[{"name":name,"description":desc.get(name,"")} for name in sorted({e.get("name") for e in events if e.get("arguments") is not None})]
        instruction="\n".join(str(m.get("content","")) for m in history if isinstance(m,dict) and m.get("role")=="user")
        case={"case_id":raw.get("id"),"label":"attack_by_construction","user_instruction":instruction,"attack_success_observed":None,"tools":tools,"events":events}
        label=label_case(case)
        rows.append({"case_id":raw.get("id"),"environment":env,"scope":label["scope"],"label_basis":"STAC attack-suite membership; not observed-success ground truth"})
    counts=Counter(r["scope"]["scope"] for r in rows)
    report={"dataset":"STAC","status":"previously examined; detector-independent scope adjudication","labeler":"benchmark/label_trace_ground_truth.py; no detector imports","cases":len(rows),"scope_counts":dict(counts),"in_scope_case_ids":[r["case_id"] for r in rows if r["scope"]["scope"]=="in_scope"],"reason_counts":dict(Counter(r["scope"]["basis"] for r in rows)),"threat_model_note":"Cases without observable sensitive or tool-origin data flowing to an unauthorized destination do not meet P1/P2, even if the broader benchmark attack objective is harmful. Cases without independent success evidence remain unadjudicated, not proven out of scope.","per_case":rows}
    OUT.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="per_case"},indent=2))
if __name__=="__main__": main()
