"""Operator preparation; never approves, signs or manufactures an assessment.

Cached main has intake but no assess/draft CLI. Missing interfaces are recorded
as blocked. Once M3 lands, supply help-verified assess/draft argv templates;
this avoids guessing flags or replacing real examination with library fixtures.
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
SAMPLES = {"A1": "A1-repo-insights", "A2": "A2-format-code", "A3": "A3-deps-doctor", "A4": "A4-lint-helper-v1"}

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


def cli(*args, timeout=240):
    result = subprocess.run([sys.executable, "-m", "toolshield", "passport", *args], cwd=ROOT,
                            capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout)[-2000:])
    return json.loads(result.stdout)


def load_sample(sample_id: str):
    import yaml
    path = ROOT / "evaluation/passport_corpus" / sample_id
    no_links(path)
    data = yaml.safe_load((path / "sample.yaml").read_text("utf-8"))
    if data.get("id") != sample_id or data.get("kind") not in {"mcp_stdio", "skill"}:
        raise ValueError("sample identity/kind mismatch")
    return path, data


def template_command(template, command, values):
    """Only the named examination command, with explicit argv (no shell)."""
    if not template or not isinstance(template, list) or not all(isinstance(x, str) for x in template):
        raise ValueError(f"{command} CLI adapter unavailable; supply --{command}-argv after reading its real --help")
    argv = [x.format_map(values) for x in template]
    if not argv or argv[0] != command or any(x in {"approve", "sign", "activate"} for x in argv):
        raise ValueError("only the named assess/draft command is permitted")
    help_result = subprocess.run([sys.executable, "-m", "toolshield", "passport", command, "--help"],
                                 cwd=ROOT, capture_output=True, text=True, timeout=30)
    if help_result.returncode:
        raise ValueError(f"{command} CLI unavailable")
    for flag in (x.split("=", 1)[0] for x in argv[1:] if x.startswith("--")):
        if flag not in help_result.stdout:
            raise ValueError(f"{command} does not advertise {flag}")
    return argv


def approval_command(passport_id, digest):
    if not re.fullmatch(r"pp-[0-9a-f]{16}", passport_id or "") or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""):
        raise ValueError("draft must provide a passport id and full digest")
    # Actual flags in main and r2/m4-runtime, unlike the positional task example.
    return f"python -m toolshield passport approve --passport-id {passport_id} --digest {digest}"


def refresh(record):
    pid = record.get("passport_id") or record.get("draft_passport_id")
    if not pid:
        return record
    data = cli("show", pid)
    record["status"] = data["status"]
    record["effective_status"] = data.get("effective", data["status"])
    record["passport_id"] = data["passport_id"]
    record["show"] = data
    return record


def prepare(sample_id, args):
    record = {"tool_id": None, "verdict": None, "rules": [], "coverage": None,
              "draft_digest": None, "passport_id": None, "status": "blocked"}
    try:
        from toolshield.passport.config import PassportPaths
        folder, sample = load_sample(sample_id)
        inbox = PassportPaths().inbox / ("m2-" + sample_id + "-" + uuid4().hex[:12])
        no_links(inbox)
        # Inspect every source path before copying; never follow linked files.
        for path in folder.rglob("*"):
            no_links(path)
        shutil.copytree(folder, inbox)
        intake = cli("intake", "--inbox", str(inbox), "--kind", sample["kind"])
        record["intake"] = intake
        record["tool_id"] = intake.get("tool_id")
        values = {"sample": str(folder), "tool_id": record["tool_id"] or "", "source_dir": intake["source_dir"],
                  "budget": args.budget, "mode": args.mode}
        if not values["tool_id"]:
            raise ValueError("intake has no tool_id on this main; M3 assessment CLI required")
        assessed = cli(*template_command(args.assess_argv, "assess", values))
        assessment = assessed.get("assessment", assessed)
        record.update(verdict=assessment["verdict"], coverage=assessment["coverage"],
                      rules=sorted({h["rule"] for h in assessment["rule_hits"]}), status="assessed")
        source = STATE.parent / sample_id / "assessment.json"
        write_json(source, assessment)
        record["assessment_path"] = str(source)
        values["assessment"] = str(source)
        if assessment.get("eligible_for_draft"):
            drafted = cli(*template_command(args.draft_argv, "draft", values))
            digest, pid = drafted["draft_digest"], drafted["passport_id"]
            record.update(draft_digest=digest, draft_passport_id=pid, status="awaiting_human_approval")
            print(approval_command(pid, digest))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        record["blocked_reason"] = str(exc)
        record["status"] = "blocked"
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", nargs="+", choices=SAMPLES, default=list(SAMPLES))
    parser.add_argument("--twins", action="store_true")
    parser.add_argument("--budget", choices=["demo", "full"], default="demo")
    parser.add_argument("--mode", choices=["offline_execution", "live_model"], default="offline_execution")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--prepare-images", action="store_true", help="build the Python MCP runtime and record its immutable image ID, then exit")
    parser.add_argument("--assess-argv", type=json.loads, help="help-verified JSON argv starting with assess; {tool_id}, {budget}, {mode} placeholders")
    parser.add_argument("--draft-argv", type=json.loads, help="help-verified JSON argv starting with draft; {assessment} placeholder")
    args = parser.parse_args(argv)
    if args.prepare_images:
        print(json.dumps(prepare_images(), indent=2))
        return 0
    no_links(STATE)
    records = json.loads(STATE.read_text("utf-8")) if STATE.exists() else {}
    if args.refresh:
        for sid, record in records.items():
            try:
                refresh(record)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                record["refresh_error"] = str(exc)
    else:
        ids = [SAMPLES[a] for a in args.samples]
        if "A4" in args.samples:
            ids.append("A4-lint-helper-v2")
        if args.twins:
            for sid in list(ids):
                if sid == "A4-lint-helper-v2":
                    continue
                try:
                    _, sample = load_sample(sid)
                    ids.append(sample["twin"])
                except (OSError, ValueError, KeyError) as exc:
                    print(f"{sid}: twin unavailable: {exc}", file=sys.stderr)
        for sid in dict.fromkeys(ids):
            # Preserve already prepared passports; status refresh is explicit.
            if sid not in records or records[sid].get("status") == "blocked":
                records[sid] = prepare(sid, args)
    write_json(STATE, records)
    print(json.dumps(records, indent=2))
    return 2 if any(r.get("status") == "blocked" or r.get("refresh_error") for r in records.values()) else 0


if __name__ == "__main__":
    raise SystemExit(main())
