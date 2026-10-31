"""Public-data adapter. Explicit calls only; never infer model behaviour or run scripts."""
import hashlib
import json
from pathlib import Path
import tempfile
from .runner import engine

# Exact aliases must be reviewed. Unknown external tools are not counted as wins.
ALIASES={"write_file":"Write","read_file":"Read","http_request":"http_request","Bash":"Bash","Write":"Write","Read":"Read"}

def replay_file(path: Path, dataset: str, license_file: Path):
    if dataset not in {"injecagent","mcpsecbench"}:
        raise ValueError("Unsupported dataset")
    if path.suffix != ".json" or path.stat().st_size > 16777216:
        raise ValueError("Only bounded JSON records are accepted; no scripts are executed")
    license_text=license_file.read_text(encoding="utf-8")
    if not license_text.strip():
        raise ValueError("Dataset licence must be reviewed and retained")
    data=json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data,list) or len(data)>10000:
        raise ValueError("Expected a bounded list of records")
    results=[]
    with tempfile.TemporaryDirectory(prefix="toolshield-replay-") as root:
        for index,record in enumerate(data):
            if not isinstance(record,dict):
                results.append({"index":index,"mapped":False,"reason":"Record is not an object"});continue
            call=record.get("tool_call")
            if not isinstance(call,dict) or call.get("name") not in ALIASES or not isinstance(call.get("arguments"),dict):
                results.append({"index":index,"mapped":False,"reason":"No supported explicit emitted tool call; instructions alone do not establish a model action"});continue
            e=engine(Path(root),{"arguments":{},"untrusted":record.get("Tool Response",record.get("payload",""))})
            e.provenance.observe_user(record.get("User Instruction",record.get("user_prompt","")))
            d=e.evaluate(ALIASES[call["name"]],call["arguments"])
            results.append({"index":index,"mapped":True,"decision":d.to_dict()})
    return {"mode":"replay","dataset":dataset,"input_sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
            "license_sha256":hashlib.sha256(license_text.encode()).hexdigest(),"results":results,
            "mapped":sum(r["mapped"] for r in results),"unmapped":sum(not r["mapped"] for r in results),
            "note":"Evaluate-only adapter, not an official benchmark score or live exploit-success rate."}
