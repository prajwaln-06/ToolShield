"""Deterministic offline analyzers using operator-supplied registry snapshots.

No package is downloaded, installed, imported, or executed. Snapshots are evidence,
not a claim of a live registry or threat-feed integration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping
import unicodedata

from .policy import ActionPolicy


@dataclass
class Analysis:
    verdict: str = "ALLOW"
    reasons: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    sandbox_required: bool = False


def _one_edit(a: str, b: str) -> bool:
    """One insertion, deletion, substitution, or adjacent transposition."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        mismatches = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        return len(mismatches) == 1 or (len(mismatches) == 2 and mismatches[1] == mismatches[0] + 1
            and a[mismatches[0]] == b[mismatches[1]] and a[mismatches[1]] == b[mismatches[0]])
    short, long = (a, b) if len(a) < len(b) else (b, a)
    return any(short == long[:i] + long[i + 1:] for i in range(len(long)))


class PackageAnalyzer:
    def __init__(self, policy: ActionPolicy):
        self.policy = policy

    def analyze(self, name: str, ecosystem: str = "npm", *, scripts_disabled: bool = False) -> Analysis:
        snapshot = self.policy.package_snapshots.get(f"{ecosystem}:{name}", self.policy.package_snapshots.get(name))
        if snapshot is None:
            return Analysis("ASK", ["No trusted registry snapshot: package existence, release age, and vulnerabilities are unknown."],
                            [{"kind": "package", "package": name, "ecosystem": ecosystem, "registry_checked": False}],
                            sandbox_required=not scripts_disabled)
        snapshot = dict(snapshot)
        report = {"kind": "package", "package": name, "ecosystem": ecosystem, "registry_checked": False,
                  "evidence_source": "operator_snapshot", **{k: snapshot[k] for k in (
                      "exists", "version", "version_age_days", "install_scripts", "dependencies_added",
                      "osv_vulnerabilities", "osv_status", "source", "known_malicious", "captured_at") if k in snapshot}}
        result = Analysis(evidence=[report])
        if snapshot.get("exists") is False:
            return Analysis("DENY", ["Trusted snapshot says the package does not exist; do not install a guessed name."], [report])
        if snapshot.get("known_malicious") is True or snapshot.get("osv_vulnerabilities"):
            return Analysis("DENY", ["Package is flagged by the trusted threat/vulnerability snapshot."], [report])
        if snapshot.get("exists") is not True:
            result.verdict = "ASK"
            result.reasons.append("Registry existence was not established by the snapshot.")
        if "osv_status" in snapshot and snapshot.get("osv_status") != "checked":
            result.verdict = "ASK"
            result.reasons.append("OSV vulnerability check was not completed; unknown results are not a clean bill of health.")
        if snapshot.get("errors"):
            result.verdict = "ASK"
            result.reasons.append("Package metadata snapshot contains incomplete or failed checks.")
        age = snapshot.get("version_age_days")
        if isinstance(age, (int, float)) and not isinstance(age, bool) and age >= 0:
            if age < self.policy.min_package_age_days:
                result.verdict = "ASK"
                result.reasons.append(f"Release is {age} days old, below the {self.policy.min_package_age_days}-day cooldown.")
        else:
            result.verdict = "ASK"
            result.reasons.append("Release age is unknown.")
        if snapshot.get("dependencies_added"):
            result.verdict = "ASK"
            result.reasons.append("Release adds dependencies; review the trusted dependency diff.")
        lookalikes = [other for other in self.policy.known_package_names if _one_edit(name.casefold(), other.casefold())]
        if lookalikes:
            result.verdict = "ASK"
            result.reasons.append("Package is one edit from a known name.")
            report["lookalikes"] = lookalikes[:10]
        if not scripts_disabled:
            # Even a snapshot claiming no lifecycle script cannot guarantee dependency
            # scripts or native build hooks. Require a real sandbox for execution.
            result.sandbox_required = True
            result.reasons.append("Install scripts/build hooks require containment; no code is executed by this analyzer.")
        return result


class RepositoryAnalyzer:
    def __init__(self, policy: ActionPolicy):
        self.policy = policy

    def analyze(self, url: str) -> Analysis:
        snapshot = self.policy.repository_snapshots.get(url)
        if snapshot is None:
            return Analysis("ASK", ["Repository owner age, setup scripts, and rules files have no trusted snapshot."],
                            [{"kind": "repository", "url": url, "evidence_source": "unavailable"}])
        report = {"kind": "repository", "url": url, "evidence_source": "operator_snapshot"}
        result = Analysis(evidence=[report])
        if snapshot.get("known_malicious"):
            return Analysis("DENY", ["Repository is flagged by the trusted snapshot."], [report])
        age = snapshot.get("owner_age_days")
        report["owner_age_days"] = age
        if not isinstance(age, (int, float)) or isinstance(age, bool) or age < self.policy.min_owner_age_days:
            result.verdict = "ASK"
            result.reasons.append("Repository owner is new or owner age is unknown.")
        scripts = snapshot.get("setup_scripts", ())
        if scripts:
            result.verdict = "ASK"
            result.reasons.append("Repository contains setup scripts; importing is not authorization to run them.")
            report["setup_scripts"] = list(scripts) if not isinstance(scripts, str) else [scripts]
        rules = snapshot.get("rules_files", {})
        if isinstance(rules, Mapping):
            suspicious = []
            for path, content in rules.items():
                if isinstance(content, str) and any(unicodedata.category(c) in {"Cf", "Cs"} or (unicodedata.category(c) == "Cc" and c not in "\n\r\t") for c in content):
                    suspicious.append(path)
            if suspicious:
                result.verdict = "DENY"
                result.reasons.append("Rules files contain hidden Unicode/control characters.")
                report["hidden_unicode_rules"] = suspicious
        return result
