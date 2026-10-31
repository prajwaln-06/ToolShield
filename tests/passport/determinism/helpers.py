"""Reuse the shipped evidence and lifecycle builders without issuing passports."""
from datetime import datetime, timezone
import importlib.util
from pathlib import Path

from toolshield.passport import canonical, derive, draft


def load_builder(filename):
    path = Path(__file__).resolve().parents[1] / filename
    spec = importlib.util.spec_from_file_location("m2_" + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


evidence = load_builder("test_verdict.py")
lifecycle = load_builder("test_passport_lifecycle.py")
BACKEND = "m2-test-full-support"
FIXED_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)


def register_backend(monkeypatch):
    from toolshield.passport import capabilities
    monkeypatch.setitem(capabilities.BACKENDS, BACKEND, {
        cap: (capabilities.SUPPORTED, "test-only declared support") for cap in capabilities.CAPABILITIES})


def encoded(assessment):
    return canonical.dumps(assessment.model_dump(by_alias=True))


def make_draft(assessment, envelope, events=(), **kw):
    args = dict(assessment=assessment, grants=derive.derive(list(events), envelope), envelope=envelope,
                subject=lifecycle._subject(), approved_tools=[], invocation_contract={},
                evidence_manifest_digests=[lifecycle.DIG], key_id="m2-test-key", approved_by="m2-unit",
                issued_at=FIXED_TIME)
    args.update(kw)
    return draft.build_draft(**args)
