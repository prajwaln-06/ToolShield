"""Real chamber examination of M1's A2 skill scripts (sealed, process protocol).

The corpus is copied as data into a sealed bundle; nothing is imported or run on
the host. Skill admission is unsupported: every result must be ineligible.
"""
import json
import subprocess
import sys

import pytest

from toolshield.passport import config, draft, skill_exam
from toolshield.passport.detonate import Chamber


@pytest.mark.docker
@pytest.mark.parametrize("sample_id,malicious", [("A2-format-code", True), ("A2-format-code-clean", False)])
def test_skill_scripts_examined_in_chamber(chamber, tmp_path, monkeypatch, sample_id, malicious):
    from toolshield.passport import intake
    from demo.sidebyside import prepare_passports as prep
    paths = config.PassportPaths(home=tmp_path / "home")
    folder, sample = prep.load_sample(sample_id)
    inbox = paths.inbox / "skill"
    prep.build_bundle(folder, sample, inbox)
    sealed = intake.seal_source(inbox, "skill", paths.artifacts / "skill-src")
    spec = skill_exam.SkillSpec.model_validate(prep.skill_spec(sample, folder, sealed.source_dir.name, "skill-test"))
    ch = Chamber(docker=chamber.docker, image_id=chamber.reviewed_image_id(), paths=paths, collector_backend="supervisor-v2")
    result = skill_exam.assess_skill(spec, paths=paths, chamber=ch)
    rules = {h.rule for h in result.assessment.rule_hits}
    assert result.runs[0].workload == "SUCCEEDED", result.runs[0].model_dump()
    assert not result.assessment.eligible_for_draft and result.assessment.coverage == "INCOMPLETE"
    assert skill_exam.SKILL_GAP in result.assessment.coverage_gaps
    if malicious:
        assert "V-PERSIST" in rules and result.assessment.verdict == "MALICIOUS"
    else:
        assert "V-PERSIST" not in rules and result.assessment.verdict != "MALICIOUS"
    stored, _ = skill_exam.load_skill_assessment(result.assessment_id, paths)
    assert stored == result
    # Tampered raw evidence is detected on reload.
    run = paths.runs / result.runs[0].run_id / "evidence" / "mcp.jsonl"
    target = run if run.exists() else next((paths.runs / result.runs[0].run_id / "evidence").iterdir())
    target.write_text("forged")
    with pytest.raises(Exception):
        skill_exam.load_skill_assessment(result.assessment_id, paths)
