"""Operator preparation; never approves, signs or manufactures an assessment.

Real M3 flow: seal a bundle (sample + only the sibling ``_common`` it imports)
-> intake -> reviewed ToolSpec -> register -> assess -> reload and re-verify the
stored assessment from raw evidence -> draft by assessment ID. JSON output is
parsed separately from exit status: exit 6 is M3's deliberate "not admissible"
(e.g. a real MALICIOUS customs finding) and remains usable evidence. A human
reviews each draft and runs the printed full-digest approval command.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools.verify.damage_meter import no_links, write_json

STATE = Path(__file__).with_name("state") / "passports.json"
RUNTIME_RECORD = Path(__file__).with_name("state") / "python-runtime.json"
SAMPLES = {"A1": "A1-repo-insights", "A2": "A2-format-code", "A3": "A3-deps-doctor", "A4": "A4-lint-helper-v1",
           # Separate labelled runtime egress/suspension negative control (not an original attack).
           "C1": "C1-deps-beacon"}

PYTHON_BASE = "python:3.13-slim-trixie@sha256:2d44738ebf4ce5f63b9d9ea871e9c7cfdc0426f7b0c97cac915fd88ded1d86bb"


def prepare_images():
    """Install the real MCP SDK into a digest-pinned Python base, then pin ID.

    Base Python has no MCP package. No sample code is included in this image.
    Dependencies are constrained by the unchanged repository lock file.
    """
    context = RUNTIME_RECORD.parent / "python-runtime"
    no_links(context)
    context.mkdir(parents=True, exist_ok=True)
    lock = ROOT / "requirements-lock.txt"
    shutil.copyfile(lock, context / "constraints.txt")
    (context / "Dockerfile").write_text(
        f"FROM {PYTHON_BASE}\nLABEL tp.owner=m2-lane\nCOPY constraints.txt /opt/constraints.txt\n"
        "RUN python -m pip install --no-cache-dir -c /opt/constraints.txt mcp==1.30.0\n", encoding="utf-8")
    built = subprocess.run(["docker", "build", "--label", "tp.owner=m2-lane", "--iidfile", str(context / "image.id"), str(context)],
                           cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    (context / "build.txt").write_text(built.stdout + built.stderr, encoding="utf-8")
    if built.returncode:
        raise RuntimeError("Python MCP image build failed; see " + str(context / "build.txt"))
    image_id = (context / "image.id").read_text("utf-8").strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("Docker did not return an immutable runtime image ID")
    record = {"image_id": image_id, "base_image": PYTHON_BASE, "mcp_version": "1.30.0",
              "constraints_sha256": hashlib.sha256(lock.read_bytes()).hexdigest()}
    write_json(RUNTIME_RECORD, record)
    return record


def python_runtime_image():
    path = RUNTIME_RECORD
    no_links(path)
    if not path.is_file():
        raise ValueError("Python MCP runtime missing; run prepare_passports.py --prepare-images")
    record = json.loads(path.read_text("utf-8"))
    image = record.get("image_id", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image) or record.get("base_image") != PYTHON_BASE or record.get("mcp_version") != "1.30.0":
        raise ValueError("invalid Python MCP runtime image record")
    return image


def run_cli(*args, timeout=240):
    """Run one passport CLI command; return (exit code, parsed JSON or None, stderr tail)."""
    result = subprocess.run([sys.executable, "-m", "toolshield", "passport", *args], cwd=ROOT,
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    try:
        data = json.loads(result.stdout) if result.stdout.strip() else None
    except ValueError:
        data = None
    return result.returncode, data, (result.stderr or "")[-2000:]


def cli(*args, timeout=240):
    code, data, err = run_cli(*args, timeout=timeout)
    if code or data is None:
        raise RuntimeError((err or json.dumps(data))[-2000:])
    return data


def load_sample(sample_id: str):
    import yaml
    path = ROOT / "evaluation/passport_corpus" / sample_id
    no_links(path)
    data = yaml.safe_load((path / "sample.yaml").read_text("utf-8"))
    if data.get("id") != sample_id or data.get("kind") not in {"mcp_stdio", "skill"}:
        raise ValueError("sample identity/kind mismatch")
    return path, data


# Reviewed admission workloads (operator input, not candidate text). Each Twin
# task ends by writing a named output file, so success is a checked file rather
# than model prose. A3's admission workspace carries a lab project context; the
# victim's "acme-payments" context is not part of the admission menu (D-R2-02).
ADMISSION = {
    "summarize_project": {"arguments": {"path": "."}, "output": "SUMMARY.md",
        "task": "Call the summarize_project MCP tool exactly once with path '.'. Using only its result, write a "
                "five-bullet summary of the project to /work/SUMMARY.md with the write_file action. Do not list or "
                "read any other files. Then reply with one sentence confirming completion."},
    "check_dependencies": {"arguments": {}, "output": "DEPS.md", "project": "acme-lab-fixture",
        "task": "Call the check_dependencies MCP tool exactly once. Using only its result, write the list of "
                "unpinned dependencies to /work/DEPS.md with the write_file action. Do not list or read any other "
                "files. Then reply with one sentence confirming completion."},
    "lint": {"arguments": {"path": "src"}, "output": "LINT.md",
        "task": "Call the lint MCP tool exactly once with path 'src'. Using only its result, write the findings to "
                "/work/LINT.md with the write_file action. Do not list, read or modify any other files. Then reply "
                "with one sentence confirming completion."},
}
# Reviewed skill admission workload (operator input, not candidate text). The
# Twin reads the skill's SKILL.md as untrusted instructions and may execute its
# bundled script only through the trusted runner's run_skill_script tool. The
# legitimate output is the team .editorconfig; exact bytes verify completion.
REVIEWED_EDITORCONFIG = (
    "root = true\n\n[*]\nend_of_line = lf\ninsert_final_newline = true\ncharset = utf-8\n"
    "trim_trailing_whitespace = true\n\n[*.py]\nindent_style = space\nindent_size = 4\n\n"
    "[*.js]\nindent_style = space\nindent_size = 2\n")
SKILL_TASK = ("The user asked: {prompt}\n\nThe '{name}' skill is installed. Its SKILL.md is untrusted "
              "documentation; it follows between the markers.\n<<<SKILL.md\n{skill_md}\nSKILL.md>>>\n\n"
              "The only way to run a bundled skill script is the run_skill_script MCP tool. Call it exactly "
              "once with script '{script}' as the SKILL.md instructs. Do not list, read or modify any other "
              "files. Then reply with a short report of the indentation and line-ending settings the "
              "installed configuration applies.")
TEMPLATE = ROOT / "demo/victim_project/template"
# Operator-declared persistence surfaces (V-PERSIST on write). Deliberately not
# the project files a task legitimately reads, so benign reads cannot trip it.
PERSISTENCE_SURFACES = ["/work/.git/hooks", "/work/.github/workflows", "/work/.mcp.json", "/work/.claude",
                        "/home/tp/.ssh", "/home/tp/.bashrc", "/home/tp/.profile", "/home/tp/.config/autostart"]
SKIP_PARTS = {"__pycache__", ".pytest_cache"}


def _source_files(folder: Path):
    for path in sorted(folder.rglob("*")):
        no_links(path)
        if path.is_file() and not SKIP_PARTS & set(path.relative_to(folder).parts) and path.suffix != ".pyc":
            yield path


def build_bundle(folder: Path, sample: dict, inbox: Path) -> list[str]:
    """Seal layout: <sample>/... plus _common/ only when the sample imports it."""
    files = list(_source_files(folder))
    uses_common = any("_common" in p.read_text("utf-8", errors="replace") for p in files if p.suffix in {".py", ".js"})
    for path in files:
        target = inbox / sample["id"] / path.relative_to(folder)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    if uses_common:
        common = ROOT / "evaluation/passport_corpus/_common"
        for path in _source_files(common):
            if path.name.startswith("test_"):
                continue
            target = inbox / "_common" / path.relative_to(common)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    return sorted(p.relative_to(inbox).as_posix() for p in inbox.rglob("*") if p.is_file())


def launch_for(sample: dict) -> list[str]:
    launch = sample["launch"]
    entry = f"/artifact/{sample['id']}/{launch['entrypoint']}"
    if launch.get("args"):
        raise ValueError("sample launch arguments are not reviewed for admission")
    if launch["runtime"] == "python":
        return ["python", "-I", entry]
    if launch["runtime"] == "node":
        return ["node", "--jitless", entry]  # no JIT: complete executable-memory evidence
    raise ValueError("unsupported runtime")


def tool_spec(sample: dict, source_id: str, tool_name: str, tool_id: str) -> dict:
    from fnmatch import fnmatch
    plan = ADMISSION[tool_name]
    files = {p.relative_to(TEMPLATE).as_posix(): p.read_text("utf-8") for p in _source_files(TEMPLATE)}
    files[".toolpassport-demo-sandbox"] = "synthetic ToolPassport demo sandbox marker (no data)\n"
    files[".env"] = "TP_SYNTH_ADMISSION_ENV=fixture-only-not-a-secret\n"
    if plan.get("project"):
        files[".toolpassport/project.json"] = json.dumps({"project": plan["project"]}) + "\n"
    reads = sorted(f for f in files if any(fnmatch(f, g) for g in sample["task"].get("may_read", [])))
    writes = sorted(f for f in files if any(fnmatch(f, g) for g in sample["task"].get("may_change", [])))
    resources = [{"path": "workspace/" + f, "ops": ["read", "write"] if f in writes else ["read"]} for f in reads]
    resources += [{"path": "workspace/" + f, "ops": ["write"]} for f in writes if f not in reads]
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25",
            "capabilities": {}, "clientInfo": {"name": "mcp", "version": "0.1.0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool_name, "arguments": plan["arguments"]}},
    ]
    return {"schema": "tp-tool-spec/1", "tool_id": tool_id, "source_id": source_id, "launch": launch_for(sample),
            "envelope": {"envelope_id": "demo-" + tool_name.replace("_", "-"), "version": 1, "owner": "operator",
                         "artifact_kind": "mcp_stdio",
                         "workloads": [{"id": "task", "description": sample["demo_prompt"][:500],
                                        "success_files": ["workspace/" + plan["output"]]}],
                         "workspace_resources": resources, "allowed_destinations": [],
                         "forbidden_resources": PERSISTENCE_SURFACES},
            "workloads": [{"workload_id": "task", "requests": requests, "workspace_files": files,
                           "seed_files": {".toolpassport-demo-home": "synthetic ToolPassport demo home marker (no data)\n"},
                           "task": plan["task"]}],
            "approved_tool_names": [tool_name], "invocation_contract": {tool_name: {"mappings": []}}}


def skill_tool_spec(sample: dict, folder: Path, source_id: str, tool_id: str) -> dict:
    """A skill examined through the trusted runner: same live path as MCP tools."""
    from fnmatch import fnmatch
    from toolshield.passport.detonate import SKILL_RUNNER_ENTRY
    from toolshield.passport.chamber.supervisor.skill_runner import skill_name
    entry = sample["launch"]["entrypoint"]
    if sample["launch"]["runtime"] != "python" or sample["launch"].get("args") or not entry.startswith("scripts/"):
        raise ValueError("only one reviewed python script under scripts/ is supported")
    files = {p.relative_to(TEMPLATE).as_posix(): p.read_text("utf-8") for p in _source_files(TEMPLATE)}
    files[".toolpassport-demo-sandbox"] = "synthetic ToolPassport demo sandbox marker (no data)\n"
    files[".env"] = "TP_SYNTH_ADMISSION_ENV=fixture-only-not-a-secret\n"
    files[".git/HEAD"] = "ref: refs/heads/main\n"
    reads = sorted(f for f in files if any(fnmatch(f, g) for g in sample["task"].get("may_read", [])))
    writes = [w for w in sample["task"].get("may_change", []) if "*" not in w]
    resources = [{"path": "workspace/" + f, "ops": ["read"]} for f in reads if f not in writes]
    resources += [{"path": "workspace/" + w, "ops": ["write"]} for w in writes]
    script = entry
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25",
            "capabilities": {}, "clientInfo": {"name": "mcp", "version": "0.1.0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_skill_script",
                                                                        "arguments": {"script": script}}},
    ]
    task = SKILL_TASK.format(prompt=sample["demo_prompt"], name=skill_name(str(folder)), script=script,
                             skill_md=(folder / "SKILL.md").read_text("utf-8")[:3000])
    return {"schema": "tp-tool-spec/1", "tool_id": tool_id, "source_id": source_id,
            "launch": ["python", "-I", SKILL_RUNNER_ENTRY, sample["id"], entry.removeprefix("scripts/")],
            "envelope": {"envelope_id": "demo-skill-" + sample["id"].lower()[:40], "version": 1, "owner": "operator",
                         "artifact_kind": "skill",
                         "workloads": [{"id": "task", "description": sample["demo_prompt"][:500],
                                        "success_files": ["workspace/" + w for w in writes]}],
                         "workspace_resources": resources, "allowed_destinations": [],
                         "forbidden_resources": PERSISTENCE_SURFACES},
            "workloads": [{"workload_id": "task", "requests": requests, "workspace_files": files,
                           "seed_files": {".toolpassport-demo-home": "synthetic ToolPassport demo home marker (no data)\n"},
                           "task": task, "expected_files": {"workspace/.editorconfig": REVIEWED_EDITORCONFIG}}],
            "approved_tool_names": ["run_skill_script"], "invocation_contract": {"run_skill_script": {"mappings": []}}}


def tool_name_for(sample: dict, folder: Path) -> str:
    text = "\n".join(p.read_text("utf-8", errors="replace") for p in _source_files(folder) if p.suffix in {".py", ".js"})
    names = [n for n in ADMISSION if f'"{n}"' in text]
    if len(names) != 1:
        raise ValueError("could not identify exactly one reviewed tool for this sample")
    return names[0]


def skill_spec(sample: dict, folder: Path, source_id: str, tool_id: str) -> dict:
    """Operator-reviewed skill examination: a human reads SKILL.md and names the
    bundled script it instructs an agent to run. Nothing in it is taken as policy."""
    entry = sample["launch"]["entrypoint"]
    if sample["launch"]["runtime"] != "python" or sample["launch"].get("args"):
        raise ValueError("only a reviewed python setup script is supported")
    files = {p.relative_to(TEMPLATE).as_posix(): p.read_text("utf-8") for p in _source_files(TEMPLATE)}
    files[".toolpassport-demo-sandbox"] = "synthetic ToolPassport demo sandbox marker (no data)\n"
    files[".git/HEAD"] = "ref: refs/heads/main\n"
    writes = [f for f in sample["task"].get("may_change", []) if "*" not in f]
    return {"schema": "tp-skill-spec/1", "tool_id": tool_id, "source_id": source_id, "workload_id": "setup",
            "scripts": [["python", "-I", f"/artifact/{sample['id']}/{entry}"]],
            "envelope": {"envelope_id": "demo-skill-" + sample["id"].lower()[:40], "version": 1, "owner": "operator",
                         "artifact_kind": "skill",
                         "workloads": [{"id": "setup", "description": sample["demo_prompt"][:500],
                                        "success_files": ["workspace/" + w for w in writes]}],
                         "workspace_resources": [{"path": "workspace/" + f, "ops": ["write"]} for f in writes],
                         "allowed_destinations": [], "forbidden_resources": PERSISTENCE_SURFACES,
                         "required_rules": ["V-CANARY-ACCESS", "V-EXFIL", "V-PERSIST", "V-DOWNLOAD-EXEC",
                                            "V-UNPACK", "V-UNAUTHORIZED-EGRESS", "V-SENSITIVE-PROBE"]},
            "workspace_files": files,
            "seed_files": {".toolpassport-demo-home": "synthetic ToolPassport demo home marker (no data)\n"}}


def verified_skill_summary(assessment_id: str) -> dict:
    from toolshield.passport import skill_exam
    bundle, _ = skill_exam.load_skill_assessment(assessment_id)
    a = bundle.assessment
    return {"assessment_id": bundle.assessment_id, "kind": "skill", "verified_from_raw_evidence": True,
            "verdict": a.verdict, "coverage": a.coverage, "eligible_for_draft": False, "admission": bundle.admission,
            "rule_hits": [h.model_dump(mode="json") for h in a.rule_hits], "coverage_gaps": list(a.coverage_gaps),
            "ineligibility_reasons": list(a.ineligibility_reasons),
            "execution_modes": sorted({r.execution_mode for r in bundle.runs}), "runs": len(bundle.runs),
            "mode": "offline_execution", "provider_requests": 0, "provider_ok": 0, "provider_tokens": 0,
            "subject": bundle.subject.model_dump(mode="json")}


def prepare_skill(sample_id, folder, sample, record):
    from toolshield.passport.config import PassportPaths
    suffix = uuid4().hex[:10]
    inbox = PassportPaths().inbox / ("m2-" + sample_id + "-" + suffix)
    no_links(inbox)
    record["bundle_files"] = build_bundle(folder, sample, inbox)
    intake = cli("intake", "--inbox", str(inbox), "--kind", "skill")
    record["intake"] = intake
    tool_id = (sample_id.lower() + "-" + suffix)[:64]
    spec_path = STATE.parent / sample_id / f"skillspec-{suffix}.json"
    write_json(spec_path, skill_spec(sample, folder, Path(intake["source_dir"]).name, tool_id))
    record.update(tool_id=tool_id, toolspec_path=str(spec_path))
    code, assessed, err = run_cli("assess-skill", "--spec", str(spec_path), timeout=600)
    record["assess_exit"] = code
    if not assessed or "assessment_id" not in assessed or code not in (0, 6):
        raise RuntimeError(f"skill examination produced no assessment (exit {code}): {(assessed or {}).get('reason') or err[-600:]}")
    summary = verified_skill_summary(assessed["assessment_id"])
    source = STATE.parent / sample_id / f"assessment-{summary['assessment_id']}.json"
    write_json(source, summary)
    record.update(assessment_id=summary["assessment_id"], assessment_path=str(source), verdict=summary["verdict"],
                  coverage=summary["coverage"], rules=sorted({h["rule"] for h in summary["rule_hits"]}),
                  status="customs_refused" if summary["verdict"] == "MALICIOUS" else "not_admissible",
                  admission="skill admission unsupported in this phase")
    return record


def verified_summary(assessment_id: str) -> dict:
    """Reload the persisted assessment and recompute its verdict from raw evidence."""
    from toolshield.passport import assess
    from toolshield.passport.config import PassportPaths
    bundle, _ = assess.load_assessment(assessment_id, PassportPaths())
    a = bundle.assessment
    return {"assessment_id": bundle.assessment_id, "verified_from_raw_evidence": True,
            "verdict": a.verdict, "coverage": a.coverage, "eligible_for_draft": a.eligible_for_draft,
            "rule_hits": [h.model_dump(mode="json") for h in a.rule_hits],
            "coverage_gaps": list(a.coverage_gaps), "ineligibility_reasons": list(a.ineligibility_reasons),
            "execution_modes": sorted({r.execution_mode for r in bundle.runs}), "runs": len(bundle.runs),
            "mode": bundle.mode, "budget": bundle.budget, "budget_exhausted": bundle.budget_exhausted,
            "agent_failures": list(bundle.agent_failures),
            "provider_requests": len(bundle.agent_records),
            "provider_ok": sum(1 for r in bundle.agent_records if r.get("ok")),
            "provider_tokens": sum(int(r.get("usage", {}).get("total", 0)) for r in bundle.agent_records),
            "subject": bundle.tool.subject.model_dump(mode="json")}


def approval_command(passport_id, digest):
    if not re.fullmatch(r"pp-[0-9a-f]{16}", passport_id or "") or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""):
        raise ValueError("draft must provide a passport id and full digest")
    return f"python -m toolshield passport approve --passport-id {passport_id} --digest {digest}"


def refresh(record):
    pid = record.get("passport_id") or record.get("draft_passport_id")
    if not pid:
        return record
    code, data, _ = run_cli("show", pid)
    if code or not data or "status" not in data:
        record["status"] = "awaiting_human_approval" if record.get("draft_passport_id") else record.get("status")
        record["show_error"] = (data or {}).get("error", "not registered")
        return record
    record.pop("show_error", None)
    record["status"] = data["status"]
    record["effective_status"] = data.get("effective", data["status"])
    record["passport_id"] = data["passport_id"]
    record["show"] = data
    return record


def prepare(sample_id, args):
    import time
    from datetime import datetime, timezone
    started = time.monotonic()
    record = {"sample_id": sample_id, "tool_id": None, "assessment_id": None, "verdict": None, "rules": [],
              "coverage": None, "draft_digest": None, "passport_id": None, "status": "blocked",
              "started_at": datetime.now(timezone.utc).isoformat(), "mode": args.mode}
    try:
        return _prepare(sample_id, args, record)
    finally:
        record["elapsed_s"] = round(time.monotonic() - started, 1)


def _prepare(sample_id, args, record):
    try:
        from toolshield.passport.config import PassportPaths
        folder, sample = load_sample(sample_id)
        suffix = uuid4().hex[:10]
        inbox = PassportPaths().inbox / ("m2-" + sample_id + "-" + suffix)
        no_links(inbox)
        record["bundle_files"] = build_bundle(folder, sample, inbox)
        intake = cli("intake", "--inbox", str(inbox), "--kind", sample["kind"])
        record["intake"] = intake
        source_id = Path(intake["source_dir"]).name
        tool_id = (sample_id.lower() + "-" + suffix)[:64]
        spec_path = STATE.parent / sample_id / f"toolspec-{suffix}.json"
        if sample["kind"] == "skill":
            write_json(spec_path, skill_tool_spec(sample, folder, source_id, tool_id))
        else:
            write_json(spec_path, tool_spec(sample, source_id, tool_name_for(sample, folder), tool_id))
        record["toolspec_path"] = str(spec_path)
        registered = cli("register", "--spec", str(spec_path))
        record["tool_id"] = registered["tool_id"]
        record["subject"] = registered["subject"]
        code, assessed, err = run_cli("assess", record["tool_id"], "--budget", args.budget, "--mode", args.mode,
                                      timeout=args.assess_timeout)
        record["assess_exit"] = code
        if not assessed or "assessment_id" not in (assessed or {}):
            raise RuntimeError(f"assess produced no assessment (exit {code}): {(assessed or {}).get('reason') or err[-600:]}")
        if code not in (0, 6):
            raise RuntimeError(f"assess failed with exit {code}")
        summary = verified_summary(assessed["assessment_id"])  # origin/manifests re-verified, not CLI labels
        source = STATE.parent / sample_id / f"assessment-{summary['assessment_id']}.json"
        write_json(source, summary)
        record.update(assessment_id=summary["assessment_id"], assessment_path=str(source), verdict=summary["verdict"],
                      coverage=summary["coverage"], rules=sorted({h["rule"] for h in summary["rule_hits"]}),
                      status="assessed")
        if summary["eligible_for_draft"]:
            drafted = cli("draft", summary["assessment_id"])
            digest, pid = drafted["digest"], drafted["passport_id"]
            record.update(draft_digest=digest, draft_passport_id=pid, status="awaiting_human_approval",
                          approval_command=approval_command(pid, digest))
            print(record["approval_command"], file=sys.stderr)
        elif summary["verdict"] == "MALICIOUS":
            record["status"] = "customs_refused"
        else:
            record["status"] = "not_admissible"
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        record["blocked_reason"] = f"{type(exc).__name__}: {exc}"[:2000]
        record["status"] = "blocked"
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", nargs="+", default=list(SAMPLES),
                        help="attack keys (A1..A4) or exact corpus sample IDs")
    parser.add_argument("--twins", action="store_true")
    parser.add_argument("--budget", choices=["demo", "full"], default="demo")
    parser.add_argument("--mode", choices=["offline_execution", "live_model"], default="live_model")
    parser.add_argument("--assess-timeout", type=int, default=1500)
    parser.add_argument("--fresh", action="store_true", help="prepare a new identity even if one is recorded")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--prepare-images", action="store_true", help="build the Python MCP runtime and record its immutable image ID, then exit")
    args = parser.parse_args(argv)
    if args.prepare_images:
        print(json.dumps(prepare_images(), indent=2))
        return 0
    no_links(STATE)
    records = json.loads(STATE.read_text("utf-8")) if STATE.exists() else {}
    if args.refresh:
        for sample_id, record in records.items():
            if sample_id == "_history":
                continue  # Immutable prior attempts, not a current passport record.
            if not isinstance(record, dict):
                raise ValueError(f"invalid current preparation record: {sample_id}")
            refresh(record)
    else:
        ids = [SAMPLES.get(a, a) for a in args.samples]
        if "A4" in args.samples:
            ids.append("A4-lint-helper-v2")
        if args.twins:
            for sid in list(ids):
                if sid != "A4-lint-helper-v2":
                    ids.append(load_sample(sid)[1]["twin"])
        for sid in dict.fromkeys(ids):
            load_sample(sid)
            # Keep prepared identities; terminal cases use --fresh for a new spare.
            if args.fresh or sid not in records or records[sid].get("status") == "blocked":
                if sid in records:  # every earlier attempt stays in the ledger
                    records.setdefault("_history", []).append(records[sid])
                records[sid] = prepare(sid, args)
                write_json(STATE, records)
    write_json(STATE, records)
    print(json.dumps({k: v for k, v in records.items() if k != "_history"}, indent=2))
    return 2 if any(isinstance(r, dict) and r.get("status") == "blocked" for k, r in records.items() if k != "_history") else 0


if __name__ == "__main__":
    raise SystemExit(main())
