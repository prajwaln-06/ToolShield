"""Shared fixtures for ToolPassport tests.

Real-boundary tests require a live Docker daemon and the built chamber image;
they skip (never pass vacuously — SEC-08) when those are absent.
"""
from __future__ import annotations

import pytest

from toolshield.passport import config
from toolshield.passport.detonate import Chamber
from toolshield.passport.dockercli import Docker


def pytest_configure(config):  # register the marker so it is not an unknown-marker warning
    config.addinivalue_line("markers", "docker: real-boundary test requiring a live Docker daemon")


@pytest.fixture(scope="session")
def docker_client() -> Docker:
    return Docker()


@pytest.fixture(scope="session")
def chamber(docker_client: Docker) -> Chamber:
    if not docker_client.daemon_ok():
        pytest.skip("Docker daemon unavailable; real-boundary test skipped (not a pass).")
    ch = Chamber(docker=docker_client)
    # The chamber image must already be built and present; building is an
    # operator step (ENV-03), not something a test does implicitly.
    present = docker_client.run(["image", "inspect", config.CHAMBER_IMAGE_TAG], timeout=20)
    if not present.ok:
        pytest.skip(f"Chamber image {config.CHAMBER_IMAGE_TAG} not present; build it first.")
    return ch
