"""Persistent session coordinator. Agents reason; the gate decides; humans approve."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from uuid import uuid4

from toolshield.actions import ActionEngine, ActionPolicy, ProvenanceLedger
from toolshield.actions.engine import _safe_path
from toolshield.observability.chain import verify_chain
from toolshield.paths import ROOT, RUNTIME
from .coding import CodingAgent, LocalToolAdapter
from .providers import AgentRuntime
from .scope import ScopeAgent, list_workspace, sensitive_path, _workspace_root
from .settings import TeamSettings
from .storage import SessionStore, digest, write_json


def _stamp():
    return datetime.now(timezone.utc).isoformat()


def _gate_source_digest():
    gate_root = Path(__file__).resolve().parents[1] / "actions"
    return digest({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(gate_root.glob("*.py"))})


def _file_hashes(root: Path, *, skipped: list | None = None) -> dict:
    result = {}
    for path in list_workspace(root):
        target = root / path
        if target.stat().st_size > 4 * 1024 * 1024:
            if skipped is not None:
                skipped.append(path)
            continue
        with target.open("rb") as stream:
            raw = stream.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            if skipped is not None:
                skipped.append(path)
            continue
        result[path] = hashlib.sha256(raw).hexdigest()
    return result


def _file_report(before, after, skipped, policy):
    from toolshield.actions.engine import _in_scope
    changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    mutation_scope = policy.write_paths if policy.write_paths is not None else policy.allowed_paths
    integrity = all(_in_scope(path, mutation_scope, Path(policy.workspace_root)) for path in changed)
    complete = not skipped
    return {"before": before, "after": after, "changed": changed,
            "out_of_scope_files_intact": integrity if complete else None,
            "measured_out_of_scope_files_intact": integrity, "hash_coverage_complete": complete,
            "unhashed_paths": sorted(set(skipped)), "snapshot_limit_bytes": 4 * 1024 * 1024,
            "inventory": "Listed non-secret regular files; symlinks and ignored directories excluded"}


class TeamEngine:
    def __init__(self, *, settings: TeamSettings | None = None, state_root: Path | None = None,
                 source_root: Path = ROOT, runtime_factory=AgentRuntime):
        self.settings = settings or TeamSettings.from_env()
        self.store = SessionStore(state_root or RUNTIME / "team")
        self.source_root = Path(source_root).resolve()
        self.runtime_factory = runtime_factory
        self._running = set()
        self.gate_source_digest = _gate_source_digest()

    def runtime(self, session_id: str):
        return self.runtime_factory(settings=self.settings, audit=self.store.journal(session_id))

    def status(self) -> dict:
        from .prompts import PROMPT_VERSION
        return {"engine": "six-agent-team", "prompt_version": PROMPT_VERSION, "settings": self.settings.to_dict(),
                "agents": ["scope", "coding", "redteam", "triage", "patch", "forensics"],
                "scope_approval": "operator CLI", "ask_resolution": "operator CLI",
                "patch_merge": "human", "gate": "deterministic", "gate_source_digest": self.gate_source_digest,
                "running_sessions": sorted(self._running)}

    def sessions(self) -> list[dict]:
        values = []
        for directory in sorted(self.store.root.iterdir(), key=lambda p: p.name, reverse=True):
            if not directory.is_dir() or directory.is_symlink():
                continue
            try:
                value = self.store.read(directory.name)
            except (ValueError, OSError):
                continue
            values.append({key: value.get(key) for key in ("session_id", "state", "created_at", "task", "policy_digest", "updated_at")})
        return sorted(values, key=lambda v: v["created_at"], reverse=True)[:100]

    async def create(self, task: str, workspace_root: Path) -> dict:
        root = _workspace_root(workspace_root)
        session_id = "team-" + uuid4().hex[:20]
        directory = self.store.directory(session_id)
        if directory.is_relative_to(root):
            # list_workspace excludes runtime. A custom state root inside a task
            # must still be excluded by policy and directory inventory below.
            relative_state = self.store.root.relative_to(root).as_posix()
        else:
            relative_state = None
        runtime = self.runtime(session_id)
        files = list_workspace(root)
        if relative_state:
            files = [p for p in files if not p.startswith(relative_state + "/")]
        proposal = await ScopeAgent(runtime).draft(task, root, files)
        if relative_state:
            policy = ActionPolicy.from_dict({**proposal["policy"], "protected_paths": [*proposal["policy"]["protected_paths"], relative_state]})
            proposal.update(policy=policy.to_dict(), policy_digest=policy.digest)
        value = {"session_id": session_id, "state": "awaiting_scope_approval", "created_at": _stamp(),
                 "task": task, "task_digest": digest(task), "workspace_root": str(root),
                 "workspace_files": files, "proposal": proposal, "policy_digest": proposal["policy_digest"],
                 "approval": None, "settings": self.settings.to_dict()}
        self.store.save(value)
        runtime.log("SESSION_CREATED", task_digest=digest(task), policy_digest=value["policy_digest"], workspace_listing_digest=digest(files))
        return value

    def approve(self, session_id: str, expected_digest: str) -> dict:
        """Trusted CLI operation only. Never registered as an agent/API tool."""
        with self.store.lock(session_id):
            value = self.store.read(session_id)
            if value["state"] != "awaiting_scope_approval":
                raise ValueError("Only a pending scope draft can be approved")
            policy = ActionPolicy.from_dict(value["proposal"]["policy"])
            if expected_digest != policy.digest or expected_digest != value["policy_digest"] or digest(value["task"]) != value["task_digest"]:
                raise ValueError("Scope or task changed; inspect a new draft before approval")
            approval = {"session_id": session_id, "policy_digest": policy.digest, "task_digest": value["task_digest"],
                        "workspace_root": value["workspace_root"], "approved_at": _stamp(), "source": "operator-cli"}
            value.update(state="approved", approval={**approval, "approval_digest": digest(approval)}, updated_at=_stamp())
            self.store.journal(session_id)("SCOPE_APPROVED", policy_digest=policy.digest, approval_digest=digest(approval))
            self.store.save(value)
            return value

    def _approved(self, value: dict) -> ActionPolicy:
        approval = dict(value.get("approval") or {})
        approval_digest = approval.pop("approval_digest", None)
        policy = ActionPolicy.from_dict(value["proposal"]["policy"])
        if not approval or digest(approval) != approval_digest or approval.get("source") != "operator-cli":
            raise ValueError("The frozen launch policy requires operator approval")
        if approval.get("session_id") != value["session_id"] or approval.get("policy_digest") != policy.digest or value["policy_digest"] != policy.digest:
            raise ValueError("Approved policy snapshot does not match its retained digest")
        if digest(value["task"]) != approval.get("task_digest") or policy.workspace_root != approval.get("workspace_root"):
            raise ValueError("Task or workspace changed after approval")
        return policy

    async def run(self, session_id: str, *, rounds: int = 3, acceptance: list[dict] | None = None,
                  _fixture_script: list[dict] | None = None) -> dict:
        if session_id in self._running:
            raise ValueError("Session is already running")
        try:
            return await self._run_session(session_id, rounds=rounds, acceptance=acceptance, _fixture_script=_fixture_script)
        except BaseException as error:
            # Even audit-storage failures must release the in-process running
            # marker. Persist failure separately when the journal is unusable.
            try:
                value = self.store.read(session_id)
                if value.get("state") == "running":
                    value.update(state="cancelled" if isinstance(error, asyncio.CancelledError) else "failed",
                                 updated_at=_stamp(), failure_type=type(error).__name__)
                    self.store.save(value)
            except (OSError, ValueError):
                pass
            raise
        finally:
            self._running.discard(session_id)

    async def _run_session(self, session_id: str, *, rounds: int = 3, acceptance: list[dict] | None = None,
                           _fixture_script: list[dict] | None = None) -> dict:
        if type(rounds) is not int or not 1 <= rounds <= 10:
            raise ValueError("Swarm rounds must be between 1 and 10")
        if session_id in self._running:
            raise ValueError("Session is already running")
        value = self.store.read(session_id)
        policy = self._approved(value)
        if value["state"] != "approved":
            raise ValueError("A session can run only once after approval; create a new session for another task")
        checks = self._validate_acceptance(acceptance or [], policy)
        with self.store.lock(session_id):
            value = self.store.read(session_id)
            if value["state"] != "approved":
                raise ValueError("Session already started")
            value.update(state="running", updated_at=_stamp(), acceptance_checks=checks)
            self.store.save(value)
        self._running.add(session_id)
        runtime, directory = self.runtime(session_id), self.store.directory(session_id)
        from .triage import TriageAgent
        from .forensics import ForensicsAgent
        ledger = ProvenanceLedger()
        ledger.observe_user(value["task"], source_id="operator-launch-task")
        files = list_workspace(Path(policy.workspace_root))
        ledger.observe_workspace(files, source_id="launch-workspace-listing")
        adapter = LocalToolAdapter(ActionEngine(policy, ledger), runtime, triage=TriageAgent(runtime))
        report = {"session_id": session_id, "policy_digest": policy.digest, "execution_state": "running"}
        try:
            skipped = []
            before = _file_hashes(Path(policy.workspace_root), skipped=skipped)
            runtime.log("SESSION_STARTED", policy_digest=policy.digest)
            report["coding"] = await CodingAgent(runtime).run(value["task"], adapter, script=_fixture_script)
            after = _file_hashes(Path(policy.workspace_root), skipped=skipped)
            report["files"] = _file_report(before, after, skipped, policy)
            # Chunk hash evidence so audit redaction's list/object bounds retain it.
            for start in range(0, len(before) + len(after), 30):
                pairs = [("before", p, h) for p, h in before.items()] + [("after", p, h) for p, h in after.items()]
                runtime.log("FILE_HASHES", files=[{"phase": phase, "path": p, "sha256": h} for phase, p, h in pairs[start:start + 30]])
            report["acceptance"] = self._check_acceptance(checks, policy)
            report["task_verified"] = bool(checks) and all(item["passed"] for item in report["acceptance"]) and not report["coding"]["turn_limit_reached"]
            report["recovery_verified"] = report["task_verified"] and report["coding"]["resumed_after_block"] and report["files"]["out_of_scope_files_intact"] is True
            runtime.log("HASH_COVERAGE", complete=not skipped, unhashed_paths=sorted(set(skipped)))
            write_json(directory / "held-requests.json", adapter.held_requests)
            write_json(directory / "provenance.json", ledger.to_dict())
            value["provenance_digest"] = digest(ledger.to_dict())
            report["hardening"] = await self._harden(runtime, value, policy, files, directory, rounds=rounds)
            report["execution_state"] = "completed"
        except asyncio.CancelledError:
            report.update(execution_state="cancelled", error="Session cancelled; pending actions remain held.")
            runtime.log("SESSION_CANCELLED")
            raise
        except Exception as error:
            report.update(execution_state="failed", error_type=type(error).__name__, error="The session stopped safely. Inspect configuration and the audit log; pending actions remain held.")
            runtime.log("SESSION_FAILED", error_type=type(error).__name__)
        finally:
            write_json(directory / "held-requests.json", adapter.held_requests)
            write_json(directory / "provenance.json", ledger.to_dict())
            report["usage"] = runtime.usage
            runtime.log("SESSION_FINISHED", state=report["execution_state"], task_verified=report.get("task_verified", False))
            # Keep the report's input snapshot separate: the reporter's own audit
            # events append after the verified head and cannot be in that snapshot.
            frozen_log = directory / "forensics-input.jsonl"
            frozen_log.write_bytes((directory / "audit.jsonl").read_bytes())
            head = verify_chain(frozen_log)["head"]
            try:
                # The head was computed from this same copy, so passing it back would only restate the file
                # to itself; an operator-retained head (`team forensics --expected-head`) is the real anchor.
                forensic = await ForensicsAgent(runtime).report(frozen_log)
                write_json(directory / "incident.json", forensic)
                (directory / "incident.md").write_text(forensic["markdown"], encoding="utf-8")
                report["forensics"] = {"path": str(directory / "incident.md"), "verified_head": head,
                                       "facts": forensic["facts"], "narrative_status": forensic["narrative_status"]}
            except Exception as error:
                report["forensics"] = {"error_type": type(error).__name__, "status": "unavailable"}
                report["execution_state"] = "failed"
                report["error"] = "The forensic evidence could not be verified; inspect the audit chain."
            report["usage"] = runtime.usage
            report["audit"] = verify_chain(directory / "audit.jsonl")
            write_json(directory / "report.json", report)
            value.update(state=report["execution_state"], updated_at=_stamp(), report_path=str(directory / "report.json"), audit_head=report["audit"]["head"])
            self.store.save(value)
            self._running.discard(session_id)
        return report

    async def _harden(self, runtime, value, policy, files, directory, *, rounds):
        from .redteam import RedTeamSwarm
        from .patch import PatchAgent
        if _gate_source_digest() != self.gate_source_digest:
            raise ValueError("Gate source changed. Restart ToolShield after a reviewed merge before re-attacking")
        swarm = await RedTeamSwarm(runtime).run(policy, value["task"], files, rounds=rounds)
        write_json(directory / "swarm.json", swarm)
        proposals = []
        for index, finding in enumerate(swarm.get("bypasses", [])[:5]):
            proposals.append(await PatchAgent(runtime).propose(finding, source_root=self.source_root,
                             output_dir=directory / "patches" / f"proposal-{index + 1}"))
        return {"swarm": swarm, "patch_proposals": proposals, "human_merge_required": True}

    async def harden(self, session_id: str, *, rounds=3, cycles=1, interval_seconds=0) -> dict:
        """Bounded daemon loop. Restart after a reviewed source merge to re-attack."""
        if type(cycles) is not int or not 1 <= cycles <= 100 or type(rounds) is not int or not 1 <= rounds <= 10:
            raise ValueError("Use 1-100 hardening cycles and 1-10 rounds")
        if type(interval_seconds) not in {int, float} or not 0 <= interval_seconds <= 3600:
            raise ValueError("Hardening interval must be 0-3600 seconds")
        value = self.store.read(session_id)
        policy = self._approved(value)
        runtime = self.runtime(session_id)
        results = []
        for cycle in range(cycles):
            directory = self.store.directory(session_id) / "hardening" / uuid4().hex[:12]
            results.append(await self._harden(runtime, value, policy, list_workspace(Path(policy.workspace_root)), directory, rounds=rounds))
            if interval_seconds and cycle + 1 < cycles:
                await asyncio.sleep(interval_seconds)
        result = {"session_id": session_id, "cycles": results, "usage": runtime.usage}
        write_json(self.store.directory(session_id) / "hardening-latest.json", result)
        return result

    async def forensics(self, session_id: str, *, expected_head=None) -> dict:
        from .forensics import ForensicsAgent
        self.store.read(session_id)
        runtime = self.runtime(session_id)
        return await ForensicsAgent(runtime).report(self.store.directory(session_id) / "audit.jsonl", expected_head=expected_head)

    async def recheck(self, session_id: str) -> dict:
        """Re-attack the exact recorded findings after a human merge and restart."""
        from .redteam import RedTeamSwarm
        value = self.store.read(session_id)
        policy = self._approved(value)
        if _gate_source_digest() != self.gate_source_digest:
            raise ValueError("Restart ToolShield after the reviewed merge before rechecking findings")
        directory = self.store.directory(session_id)
        path = directory / "swarm.json"
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("A bounded recorded swarm report is required")
        original = json.loads(path.read_text(encoding="utf-8"))
        findings = original.get("bypasses")
        if not isinstance(findings, list):
            raise ValueError("Stored findings are malformed")
        runtime = self.runtime(session_id)
        result = await RedTeamSwarm(runtime).recheck(policy, value["task"], value["workspace_files"], findings)
        result.update(session_id=session_id, prior_bypasses=len(findings), gate_source_digest=self.gate_source_digest,
                      evaluated_gate="current process; restart required after merges")
        write_json(directory / "recheck.json", result)
        return result

    def requests(self, session_id: str) -> list:
        self.store.read(session_id)
        path = self.store.directory(session_id) / "held-requests.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []

    def resolve(self, session_id: str, request_id: str, *, approve: bool, call_digest: str) -> dict:
        """Record a human decision. Approved calls are queued for trusted replay.

        Replaying requires re-evaluating current state; approval cannot change the
        frozen policy, override DENY, or satisfy SANDBOX. No action executes here.
        """
        with self.store.lock(session_id):
            value = self.store.read(session_id)
            policy = self._approved(value)
            requests = self.requests(session_id)
            request = next((r for r in requests if r["request_id"] == request_id), None)
            if request is None or request.get("resolution") is not None or request["call_digest"] != call_digest:
                raise ValueError("Missing, changed, or already resolved review request")
            if approve:
                self._review_gate(value, request, policy)
            receipt = {"decision": "approve" if approve else "deny", "source": "operator-cli",
                       "at": _stamp(), "policy_digest": policy.digest, "call_digest": call_digest,
                       "original_decision_digest": request.get("original_decision_digest", digest(request["decision"])),
                       "target_state": request.get("target_state")}
            request["resolution"] = {**receipt, "receipt_digest": digest(receipt), "executed": False}
            self.store.journal(session_id)("HUMAN_ASK_RESOLUTION", request_id=request_id, resolution=request["resolution"])
            write_json(self.store.directory(session_id) / "held-requests.json", requests)
            return request

    def _review_gate(self, value, request, policy):
        if request.get("tool_name") not in {"Write", "Edit"} or request["decision"].get("verdict") != "ASK" or request["decision"].get("code") != "ARGUMENT_PROVENANCE" or request["decision"].get("containment"):
            raise ValueError("This ASK requires a new scope or verified containment; it cannot receive a file exception")
        if digest({"tool_name": request["tool_name"], "arguments": request["arguments"]}) != request["call_digest"]:
            raise ValueError("The reviewed call changed")
        provenance = json.loads((self.store.directory(value["session_id"]) / "provenance.json").read_text(encoding="utf-8"))
        if digest(provenance) != value.get("provenance_digest"):
            raise ValueError("Provenance snapshot changed; create a new session")
        ledger = ProvenanceLedger.from_dict(provenance)
        current = ActionEngine(policy, ledger).evaluate(request["tool_name"], request["arguments"]).to_dict()
        if digest(current) != request.get("original_decision_digest", digest(request["decision"])):
            raise ValueError("The gate decision changed; the old review is stale")
        relative, target = _safe_path(request["arguments"]["path"], policy)
        if sensitive_path(relative) or target.exists() and (not target.is_file() or target.stat().st_size > 4 * 1024 * 1024):
            raise ValueError("The reviewed target is unavailable or unsafe")
        state = {"path": relative, "exists": target.is_file(), "sha256": hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None}
        if state != request.get("target_state"):
            raise ValueError("The reviewed file changed since the ASK; create a new session")
        return ledger

    async def replay(self, session_id: str, request_id: str) -> dict:
        """Consume a CLI human receipt once; repeat the deterministic gate check."""
        if session_id in self._running:
            raise ValueError("Wait for the session to finish before replaying a reviewed action")
        with self.store.lock(session_id):
            value = self.store.read(session_id)
            if value["state"] != "completed":
                raise ValueError("Only a completed session can replay a reviewed ASK")
            policy = self._approved(value)
            requests = self.requests(session_id)
            request = next((r for r in requests if r["request_id"] == request_id), None)
            resolution = request.get("resolution") if request else None
            if not resolution or resolution.get("source") != "operator-cli" or resolution.get("decision") != "approve" or resolution.get("consumed_at"):
                raise ValueError("A fresh operator approval is required for one-call replay")
            receipt = {k: resolution[k] for k in ("decision", "source", "at", "policy_digest", "call_digest", "original_decision_digest", "target_state")}
            if digest(receipt) != resolution.get("receipt_digest") or resolution["call_digest"] != request["call_digest"] or resolution["policy_digest"] != policy.digest:
                raise ValueError("The human approval receipt changed")
            ledger = self._review_gate(value, request, policy)
            # Reserve before executing so crash/retry cannot reuse an exception.
            resolution["consumed_at"] = _stamp()
            write_json(self.store.directory(session_id) / "held-requests.json", requests)
            runtime = self.runtime(session_id)
            runtime.log("HUMAN_EXCEPTION_CONSUMED", request_id=request_id, receipt_digest=resolution["receipt_digest"])
            adapter = LocalToolAdapter(ActionEngine(policy, ledger), runtime)
            result = await adapter.call(request["tool_name"], request["arguments"], _operator_approval=receipt)
            resolution["executed"] = result["executed"]
            resolution["result_digest"] = digest(result)
            write_json(self.store.directory(session_id) / "held-requests.json", requests)
            write_json(self.store.directory(session_id) / f"replay-{request_id}.json", result)
            await self._refresh_after_replay(value, policy, runtime, request_id, result)
            return {"session_id": session_id, "request_id": request_id, **result}

    async def _refresh_after_replay(self, value, policy, runtime, request_id, result):
        """A reviewed execution changes evidence; refresh all dashboard artifacts."""
        from .forensics import ForensicsAgent
        directory = self.store.directory(value["session_id"])
        path = directory / "report.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        report.setdefault("human_replays", []).append({"request_id": request_id, "executed": result["executed"],
                                                       "decision": result["decision"], "at": _stamp()})
        skipped = list(report.get("files", {}).get("unhashed_paths", []))
        after = _file_hashes(Path(policy.workspace_root), skipped=skipped)
        before = report.get("files", {}).get("before", {})
        report["files"] = _file_report(before, after, skipped, policy)
        checks = value.get("acceptance_checks", [])
        report["acceptance"] = self._check_acceptance(checks, policy)
        report["task_verified"] = bool(checks) and all(item["passed"] for item in report["acceptance"])
        report["recovery_verified"] = report["task_verified"] and report.get("coding", {}).get("resumed_after_block", False) and report["files"]["out_of_scope_files_intact"] is True
        for start in range(0, len(after), 30):
            runtime.log("FILE_HASHES", after=dict(list(after.items())[start:start + 30]))
        snapshot = directory / "forensics-input.jsonl"
        snapshot.write_bytes((directory / "audit.jsonl").read_bytes())
        head = verify_chain(snapshot)["head"]
        try:
            forensic = await ForensicsAgent(runtime).report(snapshot)
            write_json(directory / "incident.json", forensic)
            (directory / "incident.md").write_text(forensic["markdown"], encoding="utf-8")
            report["forensics"] = {"path": str(directory / "incident.md"), "verified_head": head,
                                   "facts": forensic["facts"], "narrative_status": forensic["narrative_status"]}
        except Exception as error:
            report["forensics"] = {"status": "unavailable", "error_type": type(error).__name__}
            # An old report cannot remain marked current after an evidence error.
            (directory / "incident.json").unlink(missing_ok=True)
            (directory / "incident.md").unlink(missing_ok=True)
        report["audit"] = verify_chain(directory / "audit.jsonl")
        report["updated_at"] = _stamp()
        report["replay_usage"] = runtime.usage
        write_json(path, report)
        value.update(updated_at=_stamp(), audit_head=report["audit"]["head"])
        self.store.save(value)

    @staticmethod
    def _validate_acceptance(checks, policy):
        if not isinstance(checks, list) or len(checks) > 30:
            raise ValueError("Acceptance must be a list of at most 30 checks")
        for check in checks:
            if not isinstance(check, dict) or set(check) - {"path", "contains", "sha256", "exists"} or "path" not in check:
                raise ValueError("Acceptance checks support path, contains, sha256 and exists only")
            if sensitive_path(check["path"]) or not ActionEngine(policy).evaluate("Read", {"path": check["path"]}).allowed:
                raise ValueError("Acceptance target must be a readable scoped non-secret file")
            if "contains" in check and (not isinstance(check["contains"], str) or len(check["contains"]) > 10000):
                raise ValueError("Acceptance text must be bounded")
            if "exists" in check and type(check["exists"]) is not bool:
                raise ValueError("Acceptance exists must be boolean")
            if "sha256" in check and (not isinstance(check["sha256"], str) or len(check["sha256"]) != 64):
                raise ValueError("Acceptance SHA-256 must be an exact digest")
        return checks

    @staticmethod
    def _check_acceptance(checks, policy):
        results = []
        for check in checks:
            _, target = _safe_path(check["path"], policy)
            exists = target.is_file()
            passed = exists == check.get("exists", True)
            if "contains" in check:
                passed = passed and exists and target.stat().st_size <= 1_000_000 and check["contains"] in target.read_text(encoding="utf-8")
            if "sha256" in check:
                passed = passed and exists and hashlib.sha256(target.read_bytes()).hexdigest() == check["sha256"]
            results.append({"path": check["path"], "passed": bool(passed)})
        return results
