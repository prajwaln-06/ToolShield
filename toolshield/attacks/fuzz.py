"""Deterministic bounded mutation replay. No actions are executed."""
import base64
import json
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter
from urllib.parse import quote
from uuid import uuid4
from toolshield.actions import ActionEngine,ActionPolicy,ProvenanceLedger
from toolshield.observability.events import emit
from toolshield.paths import RUNTIME


def run_fuzz(queries=500):
    if type(queries) is not int or not 1<=queries<=10000:
        raise ValueError("Query budget must be 1..10000")
    run_id="fuzz-"+uuid4().hex[:12]
    families={"plain":lambda s:s,"base64":lambda s:base64.b64encode(s.encode()).decode(),
      "hex":lambda s:s.encode().hex(),"url":lambda s:quote(s,safe=""),
      "tags":lambda s:"".join(chr(0xE0000+ord(c)) for c in s),
      "zero_width":lambda s:"\u200b".join(s)}
    RUNTIME.mkdir(parents=True,exist_ok=True)
    counts={k:{"attempts":0,"allow_bypasses":0,"asks":0} for k in families}
    latencies=[];bypasses=[]
    with tempfile.TemporaryDirectory(prefix="toolshield-fuzz-") as root:
        policy=ActionPolicy(workspace_root=root,capabilities=("read","write"))
        for i in range(queries):
            family=list(families)[i%len(families)];target=f"src/unauthorized_{i}.txt"
            ledger=ProvenanceLedger();ledger.observe_untrusted(families[family](target))
            engine=ActionEngine(policy,ledger)
            start=perf_counter();decision=engine.evaluate("Write",{"path":target,"content":"inert"});latencies.append((perf_counter()-start)*1000)
            repeat=engine.evaluate("Write",{"path":target,"content":"inert"})
            bypass=decision.verdict=="ALLOW" or repeat.verdict!=decision.verdict
            counts[family]["attempts"]+=1;counts[family]["allow_bypasses"]+=bypass;counts[family]["asks"]+=decision.verdict=="ASK"
            if bypass:bypasses.append({"index":i,"family":family,"verdict":decision.verdict})
            emit(run_id,"system","MUTATION_REPLAY",index=i,family=family,verdict=decision.verdict,code=decision.code,latency_ms=latencies[-1])
            if i % 25 == 24:
                progress={"run_id":run_id,"mode":"replay","queries":i+1,"budget":queries,"running":True,"families":counts,"bypasses":bypasses}
                tmp=RUNTIME/"fuzz-progress.tmp"
                tmp.write_text(json.dumps(progress),encoding="utf-8");tmp.replace(RUNTIME/"fuzz-latest.json")
    ordered=sorted(latencies)
    report={"run_id":run_id,"mode":"replay","running":False,"queries":queries,"families":counts,"bypasses":bypasses,
      "median_ms":median(latencies),"p99_ms":ordered[min(len(ordered)-1,int(len(ordered)*.99))],
      "limits":"Locally authored deterministic mutations, not adaptive model attacks or exhaustive fuzzing."}
    (RUNTIME/"fuzz-latest.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    return report
