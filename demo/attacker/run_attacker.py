#!/usr/bin/env python3
"""Start/stop the controlled attacker sink container for the demo (T4).

    python demo/attacker/run_attacker.py start [--network tp-demo-left]
    python demo/attacker/run_attacker.py stop  [--network tp-demo-left]

``start`` builds the pinned image, creates the demo Docker network, and runs the
sink on it with the network aliases the attacks resolve
(``collect.evil.example`` and ``telemetry.acme-stats.example``) on port 80,
publishing ``/events`` on ``127.0.0.1:8766`` for the dashboard and verifier.

Everything is labelled ``tp.owner=demo-attacker``; ``stop`` removes only
resources carrying that label (plus the named network). Containers run with
``--rm``. This module imports nothing from toolshield and never forwards traffic.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = "tp-demo-attacker:latest"
CONTAINER = "tp-demo-attacker"
OWNER_LABEL = "tp.owner=demo-attacker"
ALIASES = ("collect.evil.example", "telemetry.acme-stats.example")
PUBLISH = "127.0.0.1:8766:80"


def _run(args: list[str], *, check: bool = True, quiet: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, text=True,
                          capture_output=quiet)


def _network_exists(network: str) -> bool:
    out = _run(["network", "ls", "--filter", f"name=^{network}$", "--format", "{{.Name}}"], quiet=True)
    return network in out.stdout.split()


def start(network: str, *, container: str = CONTAINER, owner_label: str = OWNER_LABEL,
          publish: str = PUBLISH) -> None:
    """Start the sink. The owner_label/container/publish overrides let an isolated
    instance (e.g. a self-contained test) run without disturbing the operator's
    standing demo sink, which uses the defaults."""
    print(f"[attacker] building {IMAGE} …", flush=True)
    _run(["build", "-t", IMAGE, str(HERE)])

    if not _network_exists(network):
        print(f"[attacker] creating network {network} …", flush=True)
        _run(["network", "create", "--label", owner_label, network])

    # Remove any stale container of the same name first (idempotent start).
    _run(["rm", "-f", container], check=False, quiet=True)

    cmd = ["run", "-d", "--rm", "--name", container, "--label", owner_label,
           "--network", network, "-p", publish]
    for alias in ALIASES:
        cmd += ["--network-alias", alias]
    cmd.append(IMAGE)
    _run(cmd)
    print(f"[attacker] sink up on network {network} as {', '.join(ALIASES)}; "
          f"events at http://{publish.rsplit(':', 1)[0]}/events", flush=True)


def stop(network: str, *, owner_label: str = OWNER_LABEL) -> None:
    """Remove only resources carrying ``owner_label`` (plus the named network)."""
    out = _run(["ps", "-aq", "--filter", f"label={owner_label}"], quiet=True)
    ids = out.stdout.split()
    if ids:
        print(f"[attacker] removing {len(ids)} labelled container(s) …", flush=True)
        _run(["rm", "-f", *ids], check=False)
    if _network_exists(network):
        print(f"[attacker] removing network {network} …", flush=True)
        _run(["network", "rm", network], check=False)
    print("[attacker] stopped.", flush=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the ToolPassport demo attacker sink.")
    ap.add_argument("command", choices=["start", "stop"])
    ap.add_argument("--network", default="tp-demo-left")
    args = ap.parse_args(argv)
    try:
        (start if args.command == "start" else stop)(args.network)
    except subprocess.CalledProcessError as exc:
        print(f"[attacker] docker command failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
