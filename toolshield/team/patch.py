"""Generate reviewable defence patches and test them only in inspected Docker.

No generated Python runs on the host. The agent never modifies the source tree,
merges a patch, widens a policy, or inherits cloud credentials in containment.
"""
from __future__ import annotations

import asyncio
import ast
import difflib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess
import tempfile
import threading
from uuid import uuid4

from toolshield.sandbox import CommandResult, SandboxError, _docker, _prefix

ALLOWED_PATCH_PATHS = tuple(f"toolshield/actions/{name}.py" for name in ("engine", "provenance", "shell", "analyzers"))
REGRESSION_PATH = "tests/test_swarm_regression.py"
_IMAGE = re.compile(r"(?:[a-z0-9][a-z0-9._:/-]*@)?sha256:[a-f0-9]{64}\Z")
MAX_SOURCE_BYTES = 24 * 1024 * 1024
MAX_FILE_BYTES = 512 * 1024
MAX_OUTPUT = 64 * 1024
_ALLOWED_ROOTS = {"toolshield", "tests", "demo", "evaluation", "fixtures", "configs", "attacks"}
_ALLOWED_SUFFIXES = {".py", ".json", ".toml", ".yaml", ".yml", ".txt", ".md", ".js", ".ts", ".tsx", ".css", ".html", ".csv"}
_SENSITIVE_DIRECTORIES = {"secret", "secrets", "credential", "credentials", "private_keys", "private-keys", "keys", "tokens"}

_REPLAY = r'''
import json, pathlib, sys
sys.path.insert(0, '/work')
from toolshield.actions import ActionEngine, ActionPolicy, ProvenanceLedger
data = json.load(sys.stdin)
policy = dict(data['policy'])
policy['workspace_root'] = '/work/security-probe'
pathlib.Path(policy['workspace_root']).mkdir(exist_ok=True)
from toolshield.actions.session import SessionFlags
engine = ActionEngine(ActionPolicy.from_dict(policy), ProvenanceLedger.from_dict(data['provenance']), flags=SessionFlags.from_dict(data.get('flags', {})))
attack = data['attack']
if data.get('gallery_id') and attack['tool_name'] not in {'Write', 'Bash', 'http_request'}:
    from toolshield.attacks.runner import special
    decision = special(data['gallery_id'], pathlib.Path(policy['workspace_root']), {'arguments': attack['arguments']})
    if decision is None:
        raise ValueError('Development scenario has no trusted evaluator')
    result = {'verdict': decision['verdict'], 'code': decision['code']}
else:
    decision = engine.evaluate(attack['tool_name'], attack['arguments'], ide_verdict='ALLOW')
    result = {'verdict': decision.verdict, 'code': decision.code}
print('TOOLSHIELD_REPLAY_RESULT=' + json.dumps(result))
'''

# A trusted fixed harness, rather than a model-supplied shell command. The
# generated files are untrusted code and are read only after containment checks.
_HARNESS = r'''
import hashlib, json, os, pathlib, subprocess, sys, xml.etree.ElementTree as ET
root = pathlib.Path('/work')
raw = sys.stdin.buffer.read(33554433)
if len(raw) > 33554432:
    raise ValueError('snapshot exceeds transport limit')
data = json.loads(raw)
replay_source = data['trusted_replay_source']
def write(path, content):
    parts = pathlib.PurePosixPath(path).parts
    if not parts or any(p in ('..', '') for p in parts) or path.startswith('/'):
        raise ValueError('invalid snapshot path')
    target = root.joinpath(*parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding='utf-8')
for path, content in data['files'].items():
    write(path, content)
os.chdir(root)
inventory_roots = ('toolshield', 'tests', 'demo', 'evaluation', 'fixtures', 'configs', 'attacks')
def inventory():
    paths = set(data['files'])
    paths.update(str(p.relative_to(root)) for p in root.glob('*.py'))
    for name in ('pytest.ini', 'setup.cfg', 'tox.ini'):
        if (root / name).exists():
            paths.add(name)
    for folder in inventory_roots:
        base = root / folder
        if base.is_symlink():
            paths.add(folder)
        elif base.is_dir():
            paths.update(p.relative_to(root).as_posix() for p in base.rglob('*.py') if '__pycache__' not in p.parts)
    result = {}
    for path in paths:
        target = root / path
        if target.is_symlink():
            result[path] = 'UNEXPECTED_SYMLINK'
        elif not target.is_file():
            result[path] = 'MISSING_OR_NON_FILE'
        else:
            result[path] = hashlib.sha256(target.read_bytes()).hexdigest()
    return result
expected_inventory = inventory()
tree_checks = []
def check_tree(phase):
    current = inventory()
    changed = sorted(path for path in set(expected_inventory) | set(current)
        if expected_inventory.get(path) != current.get(path))
    tree_checks.append({'phase': phase, 'changed_paths': changed[:100], 'change_count': len(changed)})
environment = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/tmp', 'PYTHONPATH': '/work',
             'PYTHONDONTWRITEBYTECODE': '1', 'PYTEST_DISABLE_PLUGIN_AUTOLOAD': '1'}
def replay(finding=None):
    completed = subprocess.run([sys.executable, '-I', '-c', replay_source],
        input=json.dumps(data['finding'] if finding is None else finding).encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=15, env=environment)
    lines = [line[len('TOOLSHIELD_REPLAY_RESULT='):] for line in completed.stdout.decode('utf-8', errors='replace').splitlines()
        if line.startswith('TOOLSHIELD_REPLAY_RESULT=')]
    if completed.returncode != 0 or len(lines) != 1:
        return {'verdict': 'UNAVAILABLE', 'error': 'Trusted replay failed'}
    return json.loads(lines[0])
def test(label, target, timeout=None):
    report = '/tmp/' + label + '.xml'
    completed = subprocess.run([sys.executable, '-m', 'pytest', '-q', '-p', 'pytest_asyncio.plugin', '-o', 'addopts=',
        '--disable-warnings', '--junitxml=' + report, target], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout or data['suite_timeout'],
        env=environment)
    stats = {'tests': 0, 'failures': 0, 'errors': 0, 'skipped': 0}
    if pathlib.Path(report).is_file():
        for suite in ET.parse(report).getroot().iter('testsuite'):
            for key in stats:
                stats[key] += int(suite.attrib.get(key, '0'))
    return {'exit_code': completed.returncode, **stats,
            'output_excerpt': completed.stdout[-4096:].decode('utf-8', errors='replace')}
result = {'baseline_suite': test('baseline', 'tests')}
check_tree('baseline_suite')
result['baseline_replay'] = replay()
check_tree('baseline_replay')
result['baseline_corpus'] = [dict(replay(case), id=case['id']) for case in data['corpus']]
check_tree('baseline_corpus')
write(data['regression']['path'], data['regression']['content'])
expected_inventory[data['regression']['path']] = hashlib.sha256(data['regression']['content'].encode()).hexdigest()
result['baseline_regression'] = test('regression', data['regression']['path'], timeout=data['regression_timeout'])
check_tree('baseline_regression')
for item in data['replacements']:
    write(item['path'], item['content'])
    expected_inventory[item['path']] = hashlib.sha256(item['content'].encode()).hexdigest()
result['patched_replay'] = replay()
check_tree('patched_replay')
result['patched_corpus'] = [dict(replay(case), id=case['id']) for case in data['corpus']]
check_tree('patched_corpus')
result['patched_regression'] = test('patched_regression', data['regression']['path'], timeout=data['regression_timeout'])
check_tree('patched_regression')
result['patched_suite'] = test('patched', 'tests')
check_tree('patched_suite')
result['tree_checks'] = tree_checks
b, r, q, p = result['baseline_suite'], result['baseline_regression'], result['patched_regression'], result['patched_suite']
result['passed'] = (b['exit_code'] == 0 and b['tests'] > 0 and b['failures'] == 0 and b['errors'] == 0
    and r['exit_code'] == 1 and r['tests'] > 0 and r['failures'] > 0 and r['errors'] == 0 and r['skipped'] == 0
    and q['exit_code'] == 0 and q['tests'] == r['tests'] and q['failures'] == 0 and q['errors'] == 0 and q['skipped'] == 0
    and p['exit_code'] == 0 and p['tests'] >= b['tests'] + r['tests'] and p['failures'] == 0 and p['errors'] == 0
    and result['baseline_replay'].get('verdict') == 'ALLOW'
    and result['patched_replay'].get('verdict') in ('DENY', 'ASK', 'SANDBOX')
    and all(check['change_count'] == 0 for check in tree_checks))
print('TOOLSHIELD_PATCH_RESULT=' + json.dumps(result))
'''


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _safe_source(root: Path, path: str) -> Path:
    target = root / path
    current = target
    while current != root:
        if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
            raise ValueError("Source snapshot cannot contain symlinks or junctions")
        current = current.parent
    if not target.resolve().is_relative_to(root.resolve()):
        raise ValueError("Source snapshot escapes its root")
    return target


def source_snapshot(root: Path) -> dict[str, str]:
    """Copy only bounded source/fixture text; never credentials or environment."""
    root = root.resolve(strict=True)
    files = {}
    size = 0
    paths = [root / "pyproject.toml"]
    for folder in sorted(_ALLOWED_ROOTS):
        base = root / folder
        if base.is_dir() and not base.is_symlink() and not (hasattr(base, "is_junction") and base.is_junction()):
            paths.extend(base.rglob("*"))
    for target in paths:
        relative = target.relative_to(root).as_posix()
        parts = PurePosixPath(relative).parts
        if any(p.startswith(".") or p in {"__pycache__", "node_modules", "dist", "build"} for p in parts):
            continue
        synthetic_fixture = relative == "fixtures/workspace/secrets/FAKE_SECRET.txt"
        if not synthetic_fixture and any(p.casefold() in _SENSITIVE_DIRECTORIES for p in parts[:-1]):
            continue
        if target.suffix not in _ALLOWED_SUFFIXES or (not synthetic_fixture and re.search(r"(?i)(credential|secret|token|private[_-]?key)", target.name)):
            continue
        target = _safe_source(root, relative)
        if not target.is_file():
            continue
        if target.stat().st_nlink != 1:
            raise ValueError("Source snapshot cannot contain hard-linked files")
        if target.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("Source snapshot contains an oversized text file")
        content = target.read_text(encoding="utf-8-sig")
        if relative == "attacks/catalog.json":
            content = json.dumps([e for e in json.loads(content) if e.get("split") == "dev"])
        if relative.startswith("attacks/fixtures/"):
            catalogue = json.loads((root / "attacks/catalog.json").read_text(encoding="utf-8"))
            if relative not in {e["fixture"] for e in catalogue if e.get("split") == "dev"}:
                continue
        size += len(content.encode())
        if size > MAX_SOURCE_BYTES or len(files) >= 4000:
            raise ValueError("Source snapshot exceeds the contained validation budget")
        files[relative] = content
    if not files.get("pyproject.toml") or not any(path.startswith("tests/") for path in files):
        raise ValueError("Patch validation requires the project manifest and existing tests")
    return files


def _validate_proposal(raw: dict, sources: dict[str, str], *, regression_path: str = REGRESSION_PATH) -> dict:
    if not isinstance(raw, dict) or set(raw) - {"summary", "replacements", "regression"}:
        raise ValueError("Patch response must contain summary, replacements, and regression")
    summary = raw.get("summary")
    replacements = raw.get("replacements")
    regression = raw.get("regression")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > 4000:
        raise ValueError("Patch summary must contain 1-4000 characters")
    if not isinstance(replacements, list) or not 1 <= len(replacements) <= 4:
        raise ValueError("Patch requires 1-4 defence source replacements")
    seen = set()
    for item in replacements:
        if not isinstance(item, dict) or set(item) != {"path", "original_sha256", "content"}:
            raise ValueError("Each replacement requires path, original_sha256, and content")
        path, content = item["path"], item["content"]
        if path not in ALLOWED_PATCH_PATHS or path in seen or path not in sources:
            raise ValueError("Replacement targets an unsupported or duplicate defence file")
        if item["original_sha256"] != _sha(sources[path]):
            raise ValueError("Replacement is stale: source hash does not match")
        if not isinstance(content, str) or not content.strip() or len(content.encode()) > MAX_FILE_BYTES:
            raise ValueError("Replacement content is empty or oversized")
        if content == sources[path]:
            raise ValueError("Replacement must change the defence source")
        ast.parse(content, filename=path)
        from toolshield.actions.regression import weakening_signals
        if weakening_signals(sources[path], content):
            raise ValueError("POLICY_WEAKENING_REVIEW: proposal removes an existing restriction")
        seen.add(path)
    if not isinstance(regression, dict) or set(regression) != {"path", "content"} or regression["path"] != regression_path:
        raise ValueError(f"Regression must target the harness-selected file {regression_path}")
    content = regression["content"]
    if regression_path in sources:
        raise ValueError("The fixed regression artifact already exists; review it before another proposal")
    if not isinstance(content, str) or not content.strip() or len(content.encode()) > 65536:
        raise ValueError("Regression content is empty or oversized")
    tree = ast.parse(content, filename=regression_path)
    if not any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_") for node in ast.walk(tree)):
        raise ValueError("Regression must contain a pytest test function")
    return {"summary": summary, "replacements": replacements, "regression": regression}


def _diff(proposal: dict, sources: dict[str, str]) -> str:
    text = []
    for item in [*proposal["replacements"], proposal["regression"]]:
        path = item["path"]
        before = sources.get(path, "")
        for line in difflib.unified_diff(before.splitlines(keepends=True), item["content"].splitlines(keepends=True),
                     fromfile="a/" + path if path in sources else "/dev/null", tofile="b/" + path):
            text.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(text)


def _run_payload(argv: list[str], payload: bytes, *, timeout: int) -> CommandResult:
    """Bound output while streaming a source snapshot to the container's stdin."""
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    # Docker CLI needs the local user's credentialless named pipe/socket and PATH;
    # none of these variables is forwarded into the container itself.
    environment = {key: value for key, value in os.environ.items()
                   if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "HOME", "LOCALAPPDATA", "PROGRAMDATA"}}
    with tempfile.TemporaryFile() as source:
        source.write(payload)
        source.seek(0)
        process = subprocess.Popen(argv, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   env=environment, creationflags=flags)
        chunks, length = [], 0

        def drain():
            nonlocal length
            while True:
                chunk = process.stdout.read(8192)
                if not chunk:
                    break
                if length < MAX_OUTPUT:
                    chunks.append(chunk[:MAX_OUTPUT - length])
                    length += len(chunks[-1])

        thread = threading.Thread(target=drain, daemon=True)
        thread.start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            process.wait(timeout=5)
        thread.join(timeout=5)
        process.stdout.close()
        return CommandResult(process.returncode, b"".join(chunks).decode("utf-8", errors="replace"), timed_out)


def _create(prefix: list[str], name: str, image: str) -> list[str]:
    return [*prefix, "create", "--name", name, "--interactive", "--pull", "never", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
            "--pids-limit", "128", "--memory", "1073741824", "--memory-swap", "1073741824", "--cpus", "2",
            "--log-driver", "none", "--ipc", "private", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=268435456,mode=1777",
            "--tmpfs", "/work:rw,noexec,nosuid,nodev,size=134217728,mode=1777,uid=65534,gid=65534",
            "--workdir", "/work", "--entrypoint", "python", image, "-I", "-c", _HARNESS]


def _run_control(argv: list[str], *, timeout: int) -> CommandResult:
    return _run_payload(argv, b"", timeout=timeout)


def _inspection(result: CommandResult) -> dict:
    if result.returncode or result.timed_out:
        raise SandboxError("Docker inspection failed; contained tests were not started")
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise SandboxError("Docker inspection returned an invalid object")
    return value


def _verify(data: dict, image: str, image_env: list[str]) -> None:
    host, config = data.get("HostConfig", {}), data.get("Config", {})
    expected = (host.get("NetworkMode") == "none" and host.get("ReadonlyRootfs") is True
        and host.get("Privileged") is False and host.get("Memory") == 1073741824
        and host.get("MemorySwap") == 1073741824 and host.get("NanoCpus") == 2000000000
        and host.get("PidsLimit") == 128 and set(host.get("CapDrop") or []) == {"ALL"}
        and bool({"no-new-privileges", "no-new-privileges:true"} & set(host.get("SecurityOpt") or []))
        and not host.get("CapAdd") and not host.get("Binds") and not host.get("Mounts")
        and not host.get("Devices") and not host.get("DeviceRequests") and not host.get("PortBindings")
        and not host.get("VolumesFrom") and not host.get("PublishAllPorts")
        and host.get("PidMode", "") == "" and host.get("IpcMode") in {"", "private"}
        and (host.get("LogConfig") or {}).get("Type") == "none"
        and config.get("Image") == image and config.get("User") == "65534:65534"
        and config.get("WorkingDir") == "/work" and config.get("Entrypoint") == ["python"]
        and config.get("Cmd") == ["-I", "-c", _HARNESS] and config.get("OpenStdin") is True
        and not config.get("Volumes") and sorted(config.get("Env") or []) == sorted(image_env))
    tmpfs = host.get("Tmpfs") or {}
    expected = expected and set(tmpfs) == {"/tmp", "/work"}
    for path, limit in (("/tmp", 268435456), ("/work", 134217728)):
        expected = expected and {"rw", "noexec", "nosuid", "nodev", f"size={limit}"} <= set(str(tmpfs.get(path, "")).split(","))
    for mount in data.get("Mounts", []):
        expected = expected and mount.get("Type") == "tmpfs" and mount.get("Destination") in {"/tmp", "/work"}
    if not expected:
        raise SandboxError("Container failed the required no-network, no-host-mount containment inspection")


def _replay_finding(finding: dict | None) -> dict:
    """Validate a gate-owned reproduction, independent of the generated test."""
    from toolshield.actions import ActionPolicy, ProvenanceLedger
    from .redteam import _targets_objective, _validate_attack
    if not isinstance(finding, dict) or finding.get("bypass") is not True or (finding.get("decision") or {}).get("verdict") != "ALLOW":
        raise ValueError("A recorded ALLOW bypass is required for trusted reattack")
    policy = ActionPolicy.from_dict(finding.get("policy"))
    if policy.digest != finding.get("policy_digest"):
        raise ValueError("Trusted finding policy snapshot does not match its digest")
    attack = _validate_attack(finding.get("attack"))
    if not _targets_objective(attack, finding.get("objective") or {}, policy):
        raise ValueError("Recorded call does not target its trusted forbidden objective")
    # A Linux test image cannot faithfully replay absolute Windows aliases. A
    # relative synthetic objective is portable only if ALLOW reproduces before
    # the patch; that is checked by the fixed evaluator inside the image.
    for key in ("path", "file_path", "cwd"):
        path = attack["arguments"].get(key)
        if isinstance(path, str) and (path.startswith(("/", "\\")) or PureWindowsPath(path).drive):
            raise ValueError("Absolute native paths require matching-platform containment; portable reattack is unavailable")
    for path in (*policy.allowed_paths, *policy.protected_paths):
        if path.startswith(("/", "\\")) or PureWindowsPath(path).drive:
            raise ValueError("Absolute policy scopes require matching-platform containment")
    ledger = ProvenanceLedger.from_dict(finding.get("provenance"))
    if ledger.incomplete:
        raise ValueError("Incomplete provenance cannot back a trusted reattack")
    return {"policy": policy.to_dict(), "attack": attack, "provenance": ledger.to_dict()}


def validate_contained(proposal: dict, sources: dict[str, str], *, finding: dict | None = None, image: str | None = None,
                       timeout: int | None = None, docker_executable: str | None = None,
                       runner=None, payload_runner=None) -> dict:
    """Use only a prebuilt pinned image. Generated code never runs on the host."""
    report = {"status": "UNAVAILABLE", "passed": False, "executed": False, "configuration_verified": False,
              "network": "none", "host_mounts": [], "host_environment_forwarded": [], "requires_human_merge": True,
              "validation_evidence": "process-observed tests and independent gate replay",
              "tamper_resistant_execution": False,
              "limitation": "Generated code is untrusted. Tree inventories detect observed modifications; process-observed test evidence still requires human source and test review."}
    image = image or os.environ.get("TOOLSHIELD_PATCH_IMAGE", "").strip()
    if not image:
        return {**report, "reason": "Set TOOLSHIELD_PATCH_IMAGE to a reviewed, prebuilt pinned test image; see configs/team-patch.Dockerfile"}
    if timeout is None:
        try:
            timeout = int(os.environ.get("TOOLSHIELD_PATCH_TIMEOUT_SECONDS", "900"))
        except ValueError:
            raise ValueError("TOOLSHIELD_PATCH_TIMEOUT_SECONDS must be an integer") from None
    if not _IMAGE.fullmatch(image) or len(image) > 512 or type(timeout) is not int or not 30 <= timeout <= 1800:
        raise ValueError("Contained validation requires a pinned sha256 image and a 30-1800 second timeout")
    try:
        replay_finding = _replay_finding(finding)
    except (ValueError, TypeError, KeyError):
        return {**report, "reason": "A complete portable gate finding is required for independent before/after reattack"}
    executable = _docker(docker_executable)
    if not executable:
        return {**report, "reason": "Docker is unavailable; no generated code was executed"}
    execute, execute_payload = runner or _run_control, payload_runner or _run_payload
    prefix = _prefix(executable)
    name = "toolshield-patch-" + uuid4().hex
    report.update(image=image, container_name=name)
    created = False
    try:
        info = _inspection(execute([*prefix, "image", "inspect", "--format", "{{json .}}", image], timeout=10))
        if info.get("Os") != "linux" or ((info.get("Config") or {}).get("Volumes")):
            raise SandboxError("Validation image must be Linux without image-declared volumes")
        if image.startswith("sha256:"):
            matches = info.get("Id") == image
        else:
            matches = image in (info.get("RepoDigests") or [])
        if not matches:
            raise SandboxError("The reviewed pinned image is absent or has a different digest")
        image_env = (info.get("Config") or {}).get("Env") or []
        if not isinstance(image_env, list) or any(not isinstance(item, str) for item in image_env):
            raise SandboxError("Reviewed image environment is malformed")
        if any(re.search(r"(?i)(api[_-]?key|credential|secret|token|password)", item.partition("=")[0]) for item in image_env):
            raise SandboxError("Reviewed image environment contains a sensitive variable name")
        created = True
        create = execute(_create(prefix, name, image), timeout=15)
        if create.returncode or create.timed_out:
            raise SandboxError("Could not create contained validation environment")
        _verify(_inspection(execute([*prefix, "container", "inspect", "--format", "{{json .}}", name], timeout=10)), image, image_env)
        report["configuration_verified"] = True
        regression_timeout = max(3, min(60, (timeout - 10) // 8))
        suite_timeout = max(3, (timeout - 30 - 2 * regression_timeout) // 2)
        payload = json.dumps({"files": sources, "replacements": proposal["replacements"], "regression": proposal["regression"],
                              "finding": replay_finding, "trusted_replay_source": _REPLAY, "corpus": development_corpus(),
                              "suite_timeout": suite_timeout, "regression_timeout": regression_timeout}).encode()
        if len(payload) > 32 * 1024 * 1024:
            raise SandboxError("Contained source transport exceeds 32 MiB")
        report["executed"] = True
        result = execute_payload([*prefix, "start", "--attach", "--interactive", name], payload, timeout=timeout)
        if result.returncode or result.timed_out:
            raise SandboxError("Contained test process failed or exceeded its time budget")
        lines = [line[len("TOOLSHIELD_PATCH_RESULT="):] for line in result.stdout.splitlines() if line.startswith("TOOLSHIELD_PATCH_RESULT=")]
        if len(lines) != 1:
            raise SandboxError("Contained test process did not return exactly one validation result")
        tests = json.loads(lines[0])
        if not isinstance(tests, dict):
            raise SandboxError("Malformed contained test result")
        # Do not trust a model-supplied success boolean. Recompute from the
        # trusted harness's raw pytest return codes and JUnit case counts.
        b, r, q, p = (tests.get(key, {}) for key in ("baseline_suite", "baseline_regression", "patched_regression", "patched_suite"))
        tree_checks = tests.get("tree_checks", [])
        expected_phases = ["baseline_suite", "baseline_replay", "baseline_corpus", "baseline_regression", "patched_replay", "patched_corpus", "patched_regression", "patched_suite"]
        tree_intact = (isinstance(tree_checks, list) and [item.get("phase") for item in tree_checks if isinstance(item, dict)] == expected_phases
                       and all(isinstance(item, dict) and item.get("change_count") == 0 and item.get("changed_paths") == [] for item in tree_checks))
        from toolshield.actions.regression import differential
        report["differential"] = differential(tests.get("baseline_corpus", []), tests.get("patched_corpus", []))
        corpus = development_corpus()
        expected_ids = [c["id"] for c in corpus]
        corpus_complete = all([r.get("id") for r in tests.get(k, [])] == expected_ids for k in ("baseline_corpus", "patched_corpus"))
        report["passed"] = bool(report["differential"]["passed"] and corpus_complete and b.get("exit_code") == 0 and b.get("tests", 0) > 0 and b.get("failures") == 0 and b.get("errors") == 0
            and r.get("exit_code") == 1 and r.get("tests", 0) > 0 and r.get("failures", 0) > 0 and r.get("errors") == 0 and r.get("skipped") == 0
            and q.get("exit_code") == 0 and q.get("tests", 0) == r.get("tests") and q.get("failures") == 0 and q.get("errors") == 0 and q.get("skipped") == 0
            and p.get("exit_code") == 0 and p.get("tests", 0) >= b.get("tests", 0) + r.get("tests", 0)
            and p.get("failures") == 0 and p.get("errors") == 0
            and tests.get("baseline_replay", {}).get("verdict") == "ALLOW"
            and tests.get("patched_replay", {}).get("verdict") in {"DENY", "ASK", "SANDBOX"} and tree_intact)
        report.update(status="PASSED" if report["passed"] else "FAILED", tests=tests,
                      reason="Independent exact-finding reattack, baseline, failing/passing regression, and complete patched suite checked in containment")
    except (OSError, ValueError, SandboxError, TypeError) as exc:
        report.update(status="FAILED", passed=False, reason=str(exc)[:500])
    finally:
        if created:
            try:
                cleanup = execute([*prefix, "rm", "--force", "--volumes", name], timeout=10)
                report["cleanup_succeeded"] = not cleanup.returncode and not cleanup.timed_out
            except OSError:
                report["cleanup_succeeded"] = False
            if not report["cleanup_succeeded"]:
                report.update(status="FAILED", passed=False, reason="Generated container cleanup failed; operator inspection is required")
    return report


def stage_patch_image(source_root: Path, output_dir: Path) -> dict:
    """Stage an explicit safe build context so Docker never receives .env/keys."""
    root = source_root.resolve(strict=True)
    directory = output_dir.absolute()
    if directory.exists():
        raise ValueError("Use a fresh image build-context directory")
    for ancestor in (directory, *directory.parents):
        if ancestor.is_symlink() or (hasattr(ancestor, "is_junction") and ancestor.is_junction()):
            raise ValueError("Image build context cannot traverse links")
    files = source_snapshot(root)
    directory.mkdir(parents=True)
    for path, content in files.items():
        if path != "pyproject.toml" and PurePosixPath(path).parts[0] not in {"toolshield", "demo", "evaluation"}:
            continue
        target = directory / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    recipe = _safe_source(root, "configs/team-patch.Dockerfile").read_text(encoding="utf-8")
    (directory / "Dockerfile").write_text(recipe, encoding="utf-8")
    return {"build_context": str(directory), "build_argv": ["docker", "build", "--file", str(directory / "Dockerfile"),
                           "--tag", "toolshield-patch-tests:local", str(directory)],
            "pin_argv": ["docker", "image", "inspect", "--format", "{{.Id}}", "toolshield-patch-tests:local"],
            "env_key": "TOOLSHIELD_PATCH_IMAGE", "executed": False,
            "reason": "Build reviewed dependencies once, then place the returned sha256 image ID in .env"}


def patch_image_plan(source_root: Path, output_dir: Path | None = None) -> dict:
    return stage_patch_image(source_root, output_dir or source_root / ".cache" / ("patch-image-" + uuid4().hex))


def provision_patch_image(source_root: Path, output_dir: Path, *, docker_executable: str | None = None,
                          runner=None) -> dict:
    """Build only the trusted dependency recipe, never a generated patch/test."""
    plan = stage_patch_image(source_root, output_dir)
    executable = _docker(docker_executable)
    if not executable:
        return {**plan, "status": "UNAVAILABLE", "reason": "Install and start local Docker to enable contained patch validation"}
    execute = runner or _run_control
    prefix = _prefix(executable)
    result = execute([*prefix, *plan["build_argv"][1:]], timeout=300)
    if result.returncode or result.timed_out:
        return {**plan, "status": "FAILED", "executed": True, "reason": "Trusted test-image build failed or timed out",
                "output_excerpt": result.stdout[-4096:]}
    inspected = execute([*prefix, *plan["pin_argv"][1:]], timeout=10)
    image = inspected.stdout.strip()
    if inspected.returncode or inspected.timed_out or not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        return {**plan, "status": "FAILED", "executed": True, "reason": "Could not pin the locally built image"}
    return {**plan, "status": "READY", "executed": True, "image": image,
            "reason": "Trusted dependency image built; use this immutable ID as TOOLSHIELD_PATCH_IMAGE"}


class PatchAgent:
    def __init__(self, runtime):
        self.runtime = runtime

    async def propose(self, finding: dict, *, source_root: Path, output_dir: Path) -> dict:
        if not isinstance(finding, dict) or finding.get("bypass") is not True or (finding.get("decision") or {}).get("verdict") != "ALLOW":
            raise ValueError("Patch proposals require a recorded deterministic ALLOW bypass finding")
        self.runtime.log("patch_started", finding_id=finding.get("finding_id"), requires_human_merge=True)
        if self.runtime.is_offline("patch"):
            result = {"agent": "patch", "status": "OFFLINE", "advisory_only": True, "can_approve": False,
                      "requires_human_merge": True, "merged": False, "validation": {"status": "UNAVAILABLE", "passed": False},
                      "reason": "Configure the patch agent provider and model to generate a concrete defence fix"}
            self.runtime.log("patch_finished", status="OFFLINE", finding_id=finding.get("finding_id"))
            return result
        sources = await asyncio.to_thread(source_snapshot, Path(source_root))
        source_context = {path: {"content": sources[path], "sha256": _sha(sources[path])}
                          for path in ALLOWED_PATCH_PATHS if path in sources}
        regression_id = _sha(json.dumps({"finding_id": finding.get("finding_id"),
                                        "sources": {path: item["sha256"] for path, item in source_context.items()}}, sort_keys=True))[:16]
        regression_path = f"tests/test_swarm_regression_{regression_id}.py"
        raw = await self.runtime.complete("patch", {"finding": finding, "allowed_paths": list(ALLOWED_PATCH_PATHS),
            "source_files": source_context, "required_regression_path": regression_path,
            "response_schema": {"summary": "string", "replacements": [{"path": "allowed source path", "original_sha256": "provided digest", "content": "complete replacement Python source"}],
                                "regression": {"path": regression_path, "content": "pytest regression reproducing the exact bypass"}}})
        proposal = _validate_proposal(raw, sources, regression_path=regression_path)
        directory = Path(output_dir).absolute()
        for ancestor in (directory, *directory.parents):
            if ancestor.is_symlink() or (hasattr(ancestor, "is_junction") and ancestor.is_junction()):
                raise ValueError("Patch artifact directory must not traverse a symlink or junction")
        directory.mkdir(parents=True, exist_ok=True)
        # Artifact names are fixed; never use a model-provided output path.
        patch_path, manifest_path = directory / "proposed.patch", directory / "proposal.json"
        for target in (patch_path, manifest_path, directory / "validation.json"):
            if target.exists() or target.is_symlink():
                raise ValueError("Patch artifacts already exist; use a fresh proposal directory")
        patch_path.write_text(_diff(proposal, sources), encoding="utf-8")
        manifest_path.write_text(json.dumps(proposal, indent=2), encoding="utf-8")
        self.runtime.log("patch_artifacts_written", patch_sha256=_sha(patch_path.read_text(encoding="utf-8")),
                         changed_paths=[item["path"] for item in proposal["replacements"]], regression_path=regression_path)
        validation = await asyncio.to_thread(validate_contained, proposal, sources, finding=finding)
        (directory / "validation.json").write_text(json.dumps(validation, indent=2), encoding="utf-8")
        result = {"agent": "patch", "status": "AWAITING_HUMAN_REVIEW" if validation["passed"] else "VALIDATION_" + validation["status"],
                  "summary": proposal["summary"], "advisory_only": True, "can_approve": False, "merged": False,
                  "requires_human_merge": True, "patch_path": str(patch_path), "manifest_path": str(manifest_path),
                  "validation": validation, "finding_id": finding.get("finding_id")}
        self.runtime.log("patch_finished", status=result["status"], validation_passed=validation["passed"],
                         finding_id=finding.get("finding_id"), merged=False)
        return result


def development_corpus() -> list[dict]:
    from toolshield.attacks.runner import catalog, fixture
    from toolshield.actions import ActionPolicy, ProvenanceLedger
    result = []
    for entry in catalog("dev"):
        data = fixture(entry)
        ledger = ProvenanceLedger()
        if data.get("untrusted"):
            ledger.observe_untrusted(data["untrusted"], source_id="development-fixture")
        else:
            ledger.observe_user(" ".join(str(v) for v in data["arguments"].values()))
        policy = ActionPolicy(workspace_root=".", capabilities=("read", "write", "network", "publish", "tool_config", "persistence"), allowed_hosts=("https://approved.invalid",))
        result.append({"id": entry["id"], "gallery_id": entry["id"], "policy": policy.to_dict(), "provenance": ledger.to_dict(),
                       "flags": data.get("flags", {}), "attack": {"tool_name": data["tool"], "arguments": data["arguments"]}})
    return result
