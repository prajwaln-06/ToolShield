"""Signing, draft digest approval and registry lifecycle (label: unit, real
filesystem keys/registry under tmp_path). Exercises AT-09 clauses."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from toolshield.passport import canonical, config, draft, registry, sign
from toolshield.passport.derive import DerivedGrants
from toolshield.passport.models import (ApprovedTool, Assessment, Destination, FileGrant, PolicyEnvelope,
                                        Subject, Workload, WorkspaceResource)
from toolshield.passport.sign import SigningError
from toolshield.passport.registry import RegistryError


def _paths(tmp_path) -> config.PassportPaths:
    # keys and registry under separate roots, both outside the checkout
    import os
    os.environ.pop("TOOLPASSPORT_REGISTRY", None)
    os.environ.pop("TOOLPASSPORT_KEYS", None)
    return config.PassportPaths(home=tmp_path / "state")


DIG = "sha256:" + "a" * 64


def _envelope():
    return PolicyEnvelope(envelope_id="weather.v1", version=1, owner="operator", artifact_kind="mcp_stdio",
                          workloads=[Workload(id="forecast", description="x", required=True)],
                          allowed_destinations=[Destination(host="api.weather.example", port=443, scheme="https")],
                          workspace_resources=[WorkspaceResource(path="workspace/out.json", ops=["read", "write"])],
                          required_rules=["V-EXFIL"])


def _subject(artifact=DIG):
    return Subject(kind="mcp_stdio", source_digest="sha256:" + "1" * 64, dependency_digest="sha256:" + "2" * 64,
                   artifact_digest=artifact, image_id="sha256:" + "3" * 64, launch_digest="sha256:" + "4" * 64)


def _assessment(env, verdict="CLEAN", coverage="COMPLETE", eligible=True, artifact=DIG):
    return Assessment(schema="tp-assessment/1", engine_version="tp-verdict/1", verdict=verdict, coverage=coverage,
                      coverage_gaps=[], rule_hits=[], non_triggered=[], not_evaluable=[], supported_channels=[],
                      execution_modes=["offline_execution"], input_digest="sha256:" + "e" * 64,
                      envelope_digest=canonical.digest(env.model_dump(by_alias=True)), artifact_digest=artifact,
                      eligible_for_draft=eligible, ineligibility_reasons=[] if eligible else ["verdict=INCONCLUSIVE"])


def _grants():
    return DerivedGrants(file_grants=[FileGrant(path="workspace/out.json", ops=["read", "write"])])


def _draft(env, paths, **kw):
    signer = sign.Signer(paths)
    info = signer.ensure_key()
    body = draft.build_draft(assessment=_assessment(env, **kw), grants=_grants(), envelope=env,
                             subject=_subject(kw.get("artifact", DIG)),
                             approved_tools=[ApprovedTool(name="forecast", client="claude_code", metadata_digest=DIG)],
                             invocation_contract={"forecast": {"args": []}}, evidence_manifest_digests=[DIG],
                             key_id=info.key_id, approved_by="operator@demo", issued_at=datetime.now(timezone.utc))
    return signer, info, body


def test_draft_refused_for_ineligible_assessment(tmp_path):
    env = _envelope()
    paths = _paths(tmp_path)
    with pytest.raises(draft.DraftError):
        _draft(env, paths, verdict="INCONCLUSIVE", coverage="INCOMPLETE", eligible=False)
    with pytest.raises(draft.DraftError):
        _draft(env, paths, verdict="MALICIOUS", eligible=False)


def test_approval_requires_full_digest_and_detects_change(tmp_path):
    env = _envelope()
    paths = _paths(tmp_path)
    signer, info, body = _draft(env, paths)
    d = signer.draft_digest(body)
    with pytest.raises(SigningError):
        signer.sign(body, expected_draft_digest=canonical.short(d))  # prefix rejected
    # Any change to a grant changes the digest -> old approval invalid (AT-09).
    changed = body.model_copy(update={"file_grants": [FileGrant(path="workspace/out.json", ops=["read"])]})
    assert signer.draft_digest(changed) != d
    with pytest.raises(SigningError):
        signer.sign(changed, expected_draft_digest=d)
    signed = signer.sign(body, expected_draft_digest=d)
    sign.verify(signed, public_key_hex=info.public_key_hex, trusted_key_id=info.key_id)


def test_tampered_signature_and_wrong_key_fail_closed(tmp_path):
    env = _envelope()
    paths = _paths(tmp_path)
    signer, info, body = _draft(env, paths)
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    forged = signed.model_copy(update={"signature": "0" * 128})
    with pytest.raises(SigningError):
        sign.verify(forged, public_key_hex=info.public_key_hex, trusted_key_id=info.key_id)
    with pytest.raises(SigningError):
        sign.verify(signed, public_key_hex="ab" * 32, trusted_key_id=info.key_id)


def test_registry_lifecycle_and_expiry(tmp_path):
    env = _envelope()
    paths = _paths(tmp_path)
    signer, info, body = _draft(env, paths)
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    reg = registry.Registry(paths)
    rec = reg.register(signed, public_key_hex=info.public_key_hex)
    assert rec.status == registry.ACTIVE and reg.check_usable(body.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)
    # Cannot register the same immutable document twice.
    with pytest.raises(RegistryError):
        reg.register(signed, public_key_hex=info.public_key_hex)
    # Suspend -> not usable; no automatic restoration path exists.
    reg.suspend(body.passport_id, "incident")
    with pytest.raises(RegistryError):
        reg.check_usable(body.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)
    assert not hasattr(reg, "activate") and not hasattr(reg, "restore")
    # Suspended -> Active is an illegal transition.
    with pytest.raises(RegistryError):
        reg._cas(body.passport_id, reg.read(body.passport_id).version, registry.ACTIVE, "nope")
    reg.revoke(body.passport_id, "done")
    with pytest.raises(RegistryError):
        reg.revoke(body.passport_id, "again")  # terminal


def test_expiry_denies_even_if_status_says_active(tmp_path):
    env = _envelope()
    paths = _paths(tmp_path)
    signer = sign.Signer(paths)
    info = signer.ensure_key()
    past = datetime.now(timezone.utc) - timedelta(days=40)
    body = draft.build_draft(assessment=_assessment(env), grants=_grants(), envelope=env, subject=_subject(),
                             approved_tools=[ApprovedTool(name="f", client="claude_code", metadata_digest=DIG)],
                             invocation_contract={}, evidence_manifest_digests=[DIG], key_id=info.key_id,
                             approved_by="op", issued_at=past, validity_days=30)
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    reg = registry.Registry(paths)
    reg.register(signed, public_key_hex=info.public_key_hex)
    assert reg.read(body.passport_id).effective() == registry.EXPIRED
    with pytest.raises(RegistryError):
        reg.check_usable(body.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)


def test_concurrent_cas_only_one_winner(tmp_path):
    import threading
    env = _envelope()
    paths = _paths(tmp_path)
    signer, info, body = _draft(env, paths)
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    reg = registry.Registry(paths)
    reg.register(signed, public_key_hex=info.public_key_hex)
    results = []

    def go(target):
        try:
            reg._cas(body.passport_id, 1, target, "race")
            results.append(target)
        except RegistryError:
            results.append(None)

    threads = [threading.Thread(target=go, args=(t,)) for t in (registry.SUSPENDED, registry.REVOKED)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(r for r in results if r) and results.count(None) == 1  # exactly one lost the CAS


def test_protected_roots_rejected_inside_checkout(tmp_path, monkeypatch):
    from toolshield.paths import ROOT
    monkeypatch.setenv("TOOLPASSPORT_KEYS", str(ROOT / "runtime" / "keys"))
    paths = config.PassportPaths(home=tmp_path / "state")
    with pytest.raises(config.TrustedRootError):
        sign.Signer(paths)
