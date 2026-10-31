"""Markers for demo-infra tests (victim lanes, attacker server)."""
from __future__ import annotations


def pytest_configure(config):
    config.addinivalue_line("markers", "docker: real-container test requiring a live Docker daemon")
