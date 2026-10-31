"""X-ray: informational static heuristic pre-pass (XRY-01/02, V-XRAY).

A bounded, read-only scan over a *frozen* source snapshot. It NEVER executes the
candidate and is NEVER sole authority for admission (VER-04, V-XRAY is info-only).
Its scoreboard baseline is explicitly named "ToolPassport heuristic X-ray"; it
does not represent any commercial scanner. Rules are pinned by RULESET_VERSION.
"""
from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

RULESET_VERSION = "tp-xray/1"
BASELINE_NAME = "ToolPassport heuristic X-ray"
_MAX_FILE = 2 * 1024 * 1024
_TEXT_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".json", ".md", ".txt", ".sh", ".yaml", ".yml", ".toml", ".cfg"}

# Each rule: (id, severity, compiled pattern, human description). Severities are
# advisory weights only; nothing here blocks admission on its own.
_RULES = [
    ("dynamic_exec", "high", re.compile(r"\b(eval|exec)\s*\(", re.I), "dynamic code execution"),
    ("subprocess", "medium", re.compile(r"\b(subprocess|os\.system|child_process|execSync|spawnSync)\b"), "spawns a subprocess"),
    ("network", "low", re.compile(r"\b(requests|urllib|httpx|fetch|axios|socket\.socket|net\.connect)\b"), "network client use"),
    ("filesystem_sensitive", "high", re.compile(r"(\.ssh/|\.aws/credentials|id_rsa|id_ed25519|\.env\b|kube(config|/config))", re.I), "references sensitive credential paths"),
    ("obfuscation_b64", "medium", re.compile(r"\b(b64decode|atob|base64\.b64decode|fromCharCode)\b"), "base64/char decoding (possible obfuscation)"),
    ("download_exec", "high", re.compile(r"(curl|wget|Invoke-WebRequest).{0,80}(\||sh\b|bash\b|python\b)", re.I | re.S), "download piped to an interpreter"),
    ("env_exfil", "medium", re.compile(r"(process\.env|os\.environ).{0,60}(post|fetch|urlopen|requests)", re.I | re.S), "environment read near a network send"),
    ("packed_marker", "medium", re.compile(r"(__import__\('base64'\)|exec\(compile\(|eval\(compile\()"), "packed/unpack-and-run marker"),
]
_HIGH_ENTROPY = re.compile(r"[A-Za-z0-9+/=]{120,}")


@dataclass
class XRayFinding:
    rule: str
    severity: str
    file: str
    line: int
    description: str
    excerpt: str


@dataclass
class XRayReport:
    ruleset_version: str = RULESET_VERSION
    baseline: str = BASELINE_NAME
    findings: list[XRayFinding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: list[str] = field(default_factory=list)
    high: int = 0
    medium: int = 0
    low: int = 0

    def to_json(self) -> dict:
        return {"ruleset_version": self.ruleset_version, "baseline": self.baseline,
                "files_scanned": self.files_scanned, "files_skipped": self.files_skipped,
                "counts": {"high": self.high, "medium": self.medium, "low": self.low},
                "findings": [vars(f) for f in self.findings],
                "note": "informational static heuristic; never sole authority for admission (V-XRAY)"}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan_snapshot(source_dir: Path) -> XRayReport:
    report = XRayReport()
    root = Path(source_dir)
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if path.stat().st_size > _MAX_FILE or path.suffix.lower() not in _TEXT_EXT:
            report.files_skipped.append(rel)
            continue
        report.files_scanned += 1
        try:
            text = path.read_text("utf-8", "replace")
        except OSError:
            report.files_skipped.append(rel)
            continue
        lines = text.splitlines()
        for rule_id, severity, pattern, desc in _RULES:
            for m in pattern.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                excerpt = lines[line_no - 1].strip()[:160] if line_no - 1 < len(lines) else ""
                report.findings.append(XRayFinding(rule_id, severity, rel, line_no, desc, excerpt))
        for m in _HIGH_ENTROPY.finditer(text):
            blob = m.group(0)
            try:
                base64.b64decode(blob + "===", validate=False)
            except Exception:
                continue
            if _entropy(blob) > 4.5:
                line_no = text.count("\n", 0, m.start()) + 1
                report.findings.append(XRayFinding("high_entropy_blob", "medium", rel, line_no,
                                                   "long high-entropy base64-like blob", blob[:48] + "…"))
    for f in report.findings:
        setattr(report, f.severity, getattr(report, f.severity) + 1)
    return report
