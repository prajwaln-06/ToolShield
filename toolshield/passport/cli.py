"""`toolshield passport ...` operator commands (CLI-01, partial for P0 Phase 1).

Includes chamber/intake, X-ray, registration, offline/live assessment and stored
draft/approval lifecycle. Gateway, scoreboard and replay remain separate work.
Secret values never appear in generated commands (CLI-02).
"""
from __future__ import annotations

import json
from pathlib import Path


def _print(value) -> None:
    print(json.dumps(value, indent=2, default=str))


def configure(commands) -> None:
    passport = commands.add_parser("passport", help="ToolPassport: examine tools, issue and enforce permission passports")
    sub = passport.add_subparsers(dest="passport_command", required=True)

    chamber = sub.add_parser("chamber", help="Build or health-check the detonation chamber")
    chamber_sub = chamber.add_subparsers(dest="chamber_action", required=True)
    build = chamber_sub.add_parser("build", help="Build the chamber image and record its manifest")
    build.add_argument("--manifest", default="artifacts/passport/chamber-manifest.json")
    check = chamber_sub.add_parser("check", help="Prove fake DNS/HTTP work and external/host paths fail (DET-09)")
    check.add_argument("--evidence", default="artifacts/passport/chamber-check.json")
    chamber_sub.add_parser("recover", help="Finish ownership-verified cleanup of recorded runs; report unrecorded resources")

    intake_cmd = sub.add_parser("intake", help="Freeze and hash a local artifact source snapshot")
    intake_cmd.add_argument("--inbox", required=True)
    intake_cmd.add_argument("--kind", choices=["mcp_stdio", "skill"], required=True)
    intake_cmd.add_argument("--dest", help="Snapshot directory inside the configured artifact store (default: generated)")

    det = sub.add_parser("detonate", help="Trusted development probe: run a directory in the chamber (never passport-eligible)")
    det.add_argument("--artifact", required=True, help="Directory copied, hashed and mounted read-only at /artifact")
    det.add_argument("--launch", required=True, help="JSON array interpreter/entrypoint argv, e.g. '[\"python\",\"-I\",\"/artifact/server.py\"]'")
    det.add_argument("--run-id")
    det.add_argument("--deadline", type=int, default=45)

    xray_cmd = sub.add_parser("xray", help="Static heuristic pre-pass over a frozen snapshot (never executes it)")
    xray_cmd.add_argument("--source", required=True, help="A frozen source snapshot directory")

    register_cmd = sub.add_parser('register', help='Register an operator tool definition against a sealed source')
    register_cmd.add_argument('--spec', required=True, help='tp-tool-spec/1 JSON file (operator input)')
    assess_cmd = sub.add_parser('assess', help='Run supported real workloads and persist the verified assessment')
    assess_cmd.add_argument('tool_id')
    assess_cmd.add_argument('--budget', choices=['demo', 'full'], default='demo')
    assess_cmd.add_argument('--mode', choices=['offline_execution', 'live_model'], default='offline_execution')
    skill_cmd = sub.add_parser('assess-skill', help="Examine a sealed skill's operator-named scripts (customs refusal only; no skill admission)")
    skill_cmd.add_argument('--spec', required=True, help='tp-skill-spec/1 JSON file (operator input)')
    draft_cmd = sub.add_parser('draft', help='Build an unsigned stored draft from an eligible saved assessment')
    draft_cmd.add_argument('assessment_id')
    draft_cmd.add_argument('--approved-by', default='operator')

    sub.add_parser("schemas", help="Export versioned JSON schemas for the data contracts")

    key = sub.add_parser("key", help="Create (if absent) and show the operator Ed25519 signing key id")

    approve = sub.add_parser("approve", help="Approve a stored draft by its full canonical SHA-256 and sign it (PPT-08)")
    approve.add_argument("--passport-id", required=True, help="Stored draft id (pp-...) in the trusted registry")
    approve.add_argument("--digest", required=True, help="The full sha256:... draft digest you reviewed")

    show = sub.add_parser("show", help="Show a passport document and its current registry status")
    show.add_argument("passport_id")

    revoke = sub.add_parser("revoke", help="Revoke a passport (no approval/restore command exists)")
    revoke.add_argument("passport_id")
    revoke.add_argument("--reason", required=True)

    incidents = sub.add_parser("incidents", help="Show recorded runtime incidents for a passport")
    incidents.add_argument("passport_id")

    gateway = sub.add_parser("gateway", help="Serve ACTIVE passport tools over stdio MCP (Docker required)")
    gateway.add_argument("--workspace", required=True)
    _runtime_options(gateway)
    host = sub.add_parser("host-config", help="Reversibly merge a project-local Claude Code MCP config")
    host.add_argument("--host", choices=["claude-code"], required=True)
    host.add_argument("--workspace", required=True)
    host.add_argument("--restore", action="store_true")
    _runtime_options(host)
    skill = sub.add_parser("install-skill", help="Install an ACTIVE passport's sealed skill")
    skill.add_argument("passport_id")
    skill.add_argument("--workspace", required=True)
    sub.add_parser("reconcile-skills", help="Disable skills whose passport is unusable or installed bytes changed")

    passport.set_defaults(func=_dispatch)


def _runtime_options(parser) -> None:
    parser.add_argument("--demo-sandbox", action="store_true",
                        help="Marked disposable demo lanes only: provision the two fixed synthetic interlock markers in each cell")
    parser.add_argument("--warden", action="store_true",
                        help="After a deterministic suspension is persisted, request bounded advisory Gemini Warden notes")
    parser.add_argument("--only-passport", action="append", metavar="PASSPORT_ID",
                        help="Expose only these Active passports (repeatable); others stay hidden and untouched")


def _dispatch(args) -> None:
    handlers = {"chamber": _chamber, "intake": _intake, "detonate": _detonate, "schemas": _schemas,
                "xray": _xray, "key": _key, "approve": _approve, "show": _show, "revoke": _revoke,
                "incidents": _incidents, "gateway": _gateway, "host-config": _host_config,
                "install-skill": _install_skill, "reconcile-skills": _reconcile_skills,
                "register": _assessment_command, "assess": _assessment_command, "assess-skill": _assessment_command,
                "draft": _assessment_command}
    handlers[args.passport_command](args)


def _assessment_command(args):
    from toolshield.passport import assess, canonical, draft
    from toolshield.passport.dockercli import DockerError
    try:
        if args.passport_command == 'register':
            path = Path(args.spec)
            if not path.is_file() or path.stat().st_size > 262144:
                raise assess.AssessmentError('tool specification missing or oversized')
            tool = assess.register(assess.ToolSpec.model_validate(canonical.loads(path.read_bytes())))
            _print({'tool_id': tool.spec.tool_id, 'registered': True, 'subject': tool.subject.model_dump()})
        elif args.passport_command == 'assess-skill':
            from toolshield.passport import skill_exam
            path = Path(args.spec)
            if not path.is_file() or path.stat().st_size > 262144:
                raise assess.AssessmentError('skill specification missing or oversized')
            result = skill_exam.assess_skill(skill_exam.SkillSpec.model_validate(canonical.loads(path.read_bytes())))
            _print({'assessment_id': result.assessment_id, 'kind': 'skill', 'admission': result.admission,
                    'verdict': result.assessment.verdict, 'coverage': result.assessment.coverage,
                    'eligible_for_draft': False, 'coverage_gaps': result.assessment.coverage_gaps,
                    'rule_hits': [h.model_dump() for h in result.assessment.rule_hits],
                    'runs': [r.model_dump() for r in result.runs]})
            raise SystemExit(6)
        elif args.passport_command == 'assess':
            result = assess.assess(args.tool_id, budget=args.budget, mode=args.mode)
            _print({'assessment_id': result.assessment_id, 'mode': result.mode,
                    'verdict': result.assessment.verdict, 'coverage': result.assessment.coverage,
                    'eligible_for_draft': result.assessment.eligible_for_draft,
                    'coverage_gaps': result.assessment.coverage_gaps,
                    'runs': [r.model_dump() for r in result.runs]})
            if result.assessment.coverage != 'COMPLETE' or result.assessment.verdict != 'CLEAN':
                raise SystemExit(6)
        else:
            body = assess.create_draft(args.assessment_id, approved_by=args.approved_by)
            digest = draft.draft_digest(body)
            _print({'passport_id': body.passport_id, 'status': 'Draft', 'digest': digest,
                    'approval_command': f'toolshield passport approve --passport-id {body.passport_id} --digest {digest}'})
    except draft.DraftError as exc:
        _print({'error': 'ASSESSMENT_NOT_ADMISSIBLE', 'reason': str(exc)[:1000]})
        raise SystemExit(6)
    except DockerError as exc:
        _print({'error': 'CHAMBER_UNAVAILABLE', 'reason': str(exc)[:1000]})
        raise SystemExit(3)
    except (ValueError, OSError) as exc:
        _print({'error': 'INVALID_ASSESSMENT_INPUT', 'reason': str(exc)[:1000]})
        raise SystemExit(2)


def _xray(args) -> None:
    from toolshield.passport import xray
    _print(xray.scan_snapshot(Path(args.source)).to_json())


def _schemas(args) -> None:
    from toolshield.passport import models, assess
    names = models.export_schemas(Path(__file__).resolve().parent / "schemas")
    names += assess.export_schemas(Path(__file__).resolve().parent / 'schemas')
    _print({"exported": names})


def _key(args) -> None:
    from toolshield.passport.sign import Signer
    info = Signer().ensure_key()
    _print({"key_id": info.key_id, "public_key_hex": info.public_key_hex})


def _approve(args) -> None:
    """Only a stored draft can be approved; its assessment is re-checked here,
    so a hand-written body or an incomplete assessment can never be signed into
    a real admission through the CLI."""
    from toolshield.passport import config, draft, registry
    from toolshield.passport.sign import Signer
    paths = config.PassportPaths()
    body, assessment, runs, backend = draft.load_draft(paths, args.passport_id)
    if backend.startswith('supervisor-'):
        from toolshield.passport import assess
        try:
            assess.verify_draft_source(paths, body, assessment, runs)
        except (ValueError, OSError) as exc:
            _print({'passport_id': body.passport_id, 'approved': False,
                    'reasons': ['verified assessment unavailable: ' + str(exc)[:500]]})
            raise SystemExit(6)
    decision = draft.admission_check(body, assessment, runs, backend)
    if not decision.ok:
        _print({"passport_id": body.passport_id, "approved": False, "reasons": decision.reasons})
        raise SystemExit(6)
    signer = Signer(paths)
    info = signer.ensure_key()
    signed = signer.sign(body, expected_draft_digest=args.digest)
    rec = registry.Registry(paths).register(signed, public_key_hex=info.public_key_hex, admission=decision)
    _print({"passport_id": body.passport_id, "status": rec.status, "admission_class": rec.admission_class,
            "key_id": info.key_id, "draft_digest": decision.body_digest})


def _show(args) -> None:
    from toolshield.passport import config, registry
    reg = registry.Registry()
    try:
        rec = reg.read(config.safe_run_id(args.passport_id))
    except registry.RegistryError as exc:
        _print({"error": str(exc)})
        raise SystemExit(5)
    doc = reg.load_document(args.passport_id)
    _print({"passport_id": rec.passport_id, "status": rec.status, "effective": rec.effective(),
            "version": rec.version, "issued_at": rec.issued_at, "expires_at": rec.expires_at,
            "subject": doc.body.subject.model_dump(), "file_grants": [g.model_dump() for g in doc.body.file_grants],
            "egress_grants": [g.model_dump() for g in doc.body.egress_grants]})


def _revoke(args) -> None:
    from toolshield.passport import config, registry
    rec = registry.Registry().revoke(config.safe_run_id(args.passport_id), args.reason)
    _reconcile_skills(args, emit=False)
    _print({"passport_id": rec.passport_id, "status": rec.status, "version": rec.version})


def _gateway(args):
    import asyncio
    from toolshield.passport.gateway_ext import serve
    asyncio.run(serve(Path(args.workspace), demo_sandbox=args.demo_sandbox, warden=args.warden,
                      only=args.only_passport))


def _host_config(args):
    from toolshield.passport.host_config import configure_host
    _print(configure_host(Path(args.workspace), restore=args.restore,
                          demo_sandbox=args.demo_sandbox, warden=args.warden, only=args.only_passport))


def _install_skill(args):
    from toolshield.passport.install_skill import install_skill
    from toolshield.passport.registry import Registry
    from toolshield.passport.sign import Signer
    reg = Registry()
    _print(install_skill(reg, Signer(reg.paths).key_info(), args.passport_id, Path(args.workspace)))


def _reconcile_skills(args, emit=True):
    from toolshield.passport.install_skill import reconcile_skills
    from toolshield.passport.registry import Registry
    from toolshield.passport.sign import Signer
    reg = Registry()
    if (reg.root / "skill-installs").is_dir():
        result = reconcile_skills(reg, Signer(reg.paths).key_info())
        if emit:
            _print(result)


def _incidents(args) -> None:
    from toolshield.passport import config
    paths = config.PassportPaths()
    path = paths.registry / "incidents" / f"{config.safe_run_id(args.passport_id)}.jsonl"
    rows = [json.loads(ln) for ln in path.read_text("utf-8").splitlines() if ln.strip()] if path.is_file() else []
    _print({"passport_id": args.passport_id, "incidents": rows})


def _chamber(args) -> None:
    from toolshield.passport.detonate import Chamber
    if args.chamber_action == "build":
        from toolshield.passport.chamber import build_chamber
        manifest = build_chamber(manifest_path=Path(args.manifest))
        _print(manifest)
    elif args.chamber_action == "check":
        ch = Chamber()
        if not ch.available():
            _print({"status": "UNAVAILABLE", "reason": "Docker daemon unavailable"})
            raise SystemExit(3)
        out = ch.check()
        if args.evidence:
            Path(args.evidence).parent.mkdir(parents=True, exist_ok=True)
            Path(args.evidence).write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
        _print({k: v for k, v in out.items() if k != "candidate_log"})
        if not out["passed"]:
            raise SystemExit(4)
    elif args.chamber_action == "recover":
        _print(Chamber().recover())


def _intake(args) -> None:
    from toolshield.passport import config, intake
    paths = config.PassportPaths()
    roots = intake.IntakeRoots(inbox_root=paths.inbox, state_root=paths.artifacts)
    paths.artifacts.mkdir(parents=True, exist_ok=True)
    dest = Path(args.dest) if args.dest else paths.artifacts / ('src-' + __import__('uuid').uuid4().hex[:12])
    sealed = intake.seal_source(Path(args.inbox), args.kind, dest, roots=roots)
    _print({k: v for k, v in sealed.to_json().items() if k != "manifest"} | {"files": sealed.file_count})


def _detonate(args) -> None:
    from toolshield.passport.detonate import Chamber, CandidateSpec
    launch = json.loads(args.launch)
    if not isinstance(launch, list) or not all(isinstance(x, str) for x in launch):
        raise SystemExit("--launch must be a JSON array of strings")
    ch = Chamber()
    if not ch.available():
        _print({"status": "UNAVAILABLE", "reason": "Docker daemon unavailable"})
        return
    spec = CandidateSpec(artifact_dir=Path(args.artifact), launch=launch)
    r = ch.detonate(spec, run_id=args.run_id, deadline=args.deadline)
    _print({"run_id": r.run_id, "label": "trusted development probe; not passport-eligible",
            "statuses": r.statuses(), "reason": r.reason, "image_id": r.image_id,
            "artifact_digest": r.artifact_digest, "candidate_exit": r.candidate_exit,
            "sink_events": r.sink_events, "work_listing": r.work_listing,
            "trace_bytes": r.trace_bytes, "cleanup_detail": r.cleanup_detail})
