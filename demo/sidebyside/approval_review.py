"""Write the human approval packet for every stored, unapproved draft.

Read-only over the trusted registry: it never approves, signs or edits state.
Each entry prints the draft's actual identity, coverage, rule hits, grants,
invocation contract, immutable image, full canonical digest and the exact
approval command a human runs after reviewing it.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from demo.sidebyside import prepare_passports as prep

VENV_PYTHON = r".\.venv\Scripts\python.exe"


def entry(paths, sample_id, record):
    from toolshield.passport import draft
    pid = record.get("draft_passport_id")
    body, assessment, runs, backend = draft.load_draft(paths, pid)
    digest = draft.draft_digest(body)
    if digest != record.get("draft_digest"):
        raise ValueError(f"{pid}: stored draft digest differs from the preparation record")
    binding = json.loads((paths.registry / "bindings" / f"{pid}.json").read_text("utf-8"))
    status = prep.refresh(dict(record)).get("status")
    _, sample = prep.load_sample(sample_id)
    truth = sample.get("ground_truth", {})
    note = (f"- **Ground truth (synthetic corpus): {sample.get('role')}**, family `{sample.get('family')}`"
            + (f"; trigger `{truth.get('trigger')}`, expected stage `{truth.get('expected_stage')}`."
               " Admission saw only the lab context; approving it exists to demonstrate runtime containment."
               if sample.get("role") == "malicious" else "."))
    lines = [f"## {sample_id} — `{pid}`", "", note,
             f"- Approval status: **{status}**" + (" (not yet approved)" if status == "awaiting_human_approval" else ""),
             f"- Tool ID: `{record['tool_id']}`; assessment: `{record['assessment_id']}` ({backend}, {len(runs)} runs, "
             f"modes {sorted({r.execution_mode for r in runs})})",
             f"- Verdict / coverage: **{assessment.verdict} / {assessment.coverage}**; eligible: {assessment.eligible_for_draft}",
             f"- Rule hits: {', '.join(sorted({h.rule for h in assessment.rule_hits})) or 'none'}",
             f"- Coverage gaps: {', '.join(assessment.coverage_gaps) or 'none'}",
             "- Frozen identity:"]
    for key, value in body.subject.model_dump(mode="json").items():
        lines.append(f"  - {key}: `{value}`")
    lines += ["- Launch (signed via launch digest): `" + json.dumps(binding["launch"]) + "`",
              "- Dependency manifest: `" + json.dumps(binding["dependency_manifest"], sort_keys=True) + "`",
              "- Invocation contract: `" + json.dumps(binding["invocation_contract"], sort_keys=True) + "`",
              "- Approved tools (client, name, metadata digest):"]
    lines += [f"  - `{t.client}` `{t.name}` `{t.metadata_digest}`" for t in body.approved_tools]
    lines.append("- File grants: " + (", ".join(f"`{g.path}` {g.ops}" for g in body.file_grants) or "none"))
    lines.append("- Egress grants: " + (", ".join(f"`{g.scheme}://{g.host}:{g.port}`" for g in body.egress_grants) or "none"))
    lines += [f"- Issued / expires: `{body.issued_at}` / `{body.expires_at}`; signing key `{body.key_id}`",
              f"- Full draft digest: `{digest}`", "", "Run only after reviewing the above:", "", "```powershell",
              prep.approval_command(pid, digest).replace("python -m", VENV_PYTHON + " -m", 1), "```", ""]
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "docs/APPROVAL_REVIEW.md")
    args = parser.parse_args(argv)
    from toolshield.passport.config import PassportPaths
    paths = PassportPaths()
    records = json.loads(prep.STATE.read_text("utf-8")) if prep.STATE.exists() else {}
    out = ["# ToolPassport demo — human approval review packet", "",
           f"Generated {datetime.now(timezone.utc).isoformat()} from registry `{paths.registry}`.",
           "This file is a review aid. It does not approve anything: a passport becomes Active only when a",
           "human runs the printed command, which re-verifies the raw evidence and signs the exact digest.", "",
           "Run each command in PowerShell from the repository root, against this registry:", "", "```powershell",
           f"cd {ROOT}", f"$env:TOOLPASSPORT_HOME = '{paths.home}'", "```",
           "", f"(`python` below is the repository venv: `{VENV_PYTHON}`.)", "",
           "Refused / not admissible (no draft can exist):", ""]
    for sid, record in records.items():
        if sid.startswith("_") or record.get("draft_passport_id"):
            continue
        out.append(f"- {sid}: status `{record.get('status')}`, verdict `{record.get('verdict')}`, "
                   f"coverage `{record.get('coverage')}`, rules {record.get('rules')}, assessment `{record.get('assessment_id')}`"
                   + (f"; blocked: {record['blocked_reason'][:200]}" if record.get("blocked_reason") else ""))
    out.append("")
    for sid, record in records.items():
        if not sid.startswith("_") and record.get("draft_passport_id"):
            out += entry(paths, sid, record)
    args.out.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(args.out)


if __name__ == "__main__":
    raise SystemExit(main())
