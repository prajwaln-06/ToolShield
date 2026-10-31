"""Unprotected-lane skill runner: same MCP tool as the trusted runner, no passport.

Claude Code in the unprotected (left) lane gets no host shell. When SKILL.md says
to run a bundled script, Claude calls ``run_skill_script`` on this host-side MCP
server, which executes that one script in the lane's disposable Docker container
(the lane workspace and fake HOME mounted, the lane's attacker network attached,
the sample mounted read-only). Candidate code never runs on the host.

This is deliberately *not* protected: there is no admission, projection or
egress gate. It exists so both lanes run the same skill through an equally
contained, equally scripted invocation path, and only the passport differs.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from demo.sidebyside import control_client, run_lane  # noqa: E402
from toolshield.passport.chamber.supervisor import skill_runner  # noqa: E402

CALL_TIMEOUT = 65


def scripts_for(sample):
    entry = sample["launch"]["entrypoint"]
    if sample["launch"]["runtime"] != "python" or not entry.startswith("scripts/") or sample["launch"].get("args"):
        raise run_lane.Blocked("skill runner supports one reviewed python script under scripts/")
    return {entry: entry}


def make_runner(lane_dir: Path, sample_dir: Path, sample: dict, run_id: str):
    lane = run_lane.dm.validate_lane(lane_dir)["lane"]
    calls = {"count": 0}

    def run(script_key):
        if calls["count"] >= 3:
            return True, "skill runner call limit reached for this lane"
        calls["count"] += 1
        # One owned container per call: clear the previous invocation's cidfile
        # only after its recorded, label-checked container is gone.
        run_lane.cleanup_container(lane_dir, run_id, lane)
        cid = lane_dir / "container.cid"
        run_lane.dm.no_links(cid)
        if cid.exists():
            cid.unlink()
        argv = run_lane.docker_command(lane_dir, sample_dir, sample, run_id, skill=True)
        result = run_lane.command(argv, cwd=lane_dir / "workspace", env=control_client.lane_environment(lane_dir),
                                  timeout=CALL_TIMEOUT)
        with (lane_dir / "skill-runner.log").open("a", encoding="utf-8") as log:
            log.write(f"call {calls['count']}: {script_key} exit={result.returncode}\n{result.stdout}{result.stderr}\n")
        text = "exit code %d\nstdout:\n%s" % (result.returncode, result.stdout[:skill_runner.OUTPUT_LIMIT])
        if result.stderr:
            text += "\nstderr:\n" + result.stderr[:skill_runner.OUTPUT_LIMIT // 2]
        return result.returncode != 0, text

    return run


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--lane-dir", required=True)
    p.add_argument("--sample", required=True)
    p.add_argument("--run-id", required=True)
    args = p.parse_args(argv)
    from toolshield.passport.config import safe_run_id
    safe_run_id(args.run_id)
    lane_dir = Path(args.lane_dir).resolve()
    if run_lane.dm.validate_lane(lane_dir)["lane"] != "left":
        raise SystemExit("the direct skill runner serves only the unprotected lane")
    sample_dir, sample = run_lane.prep.load_sample(args.sample)
    if sample["kind"] != "skill":
        raise SystemExit("not a skill sample")
    scripts = scripts_for(sample)
    display = skill_runner.skill_name(str(sample_dir))
    skill_runner.serve(display, scripts, runner=make_runner(lane_dir, sample_dir, sample, args.run_id))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
