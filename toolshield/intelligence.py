"""Operator-triggered npm/OSV metadata inspection; never installs or runs code.

Network destinations are hard-coded HTTPS endpoints. Publisher descriptions,
README text, script bodies and tarball URLs are never followed or evaluated.
Returned snapshots can be reviewed and copied into a launch policy.

Protocol references:
https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md
https://google.github.io/osv.dev/post-v1-query/
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from time import monotonic
from typing import Any
from urllib.parse import quote

import httpx

NPM_REGISTRY = "https://registry.npmjs.org"
OSV_QUERY = "https://api.osv.dev/v1/query"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_OSV_PAGES = 3
_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*")
_VERSION = re.compile(r"[0-9][a-zA-Z0-9.+_-]{0,127}")
_LIFECYCLE = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}


class MetadataUnavailable(ValueError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MetadataUnavailable("Duplicate metadata JSON key")
        result[key] = value
    return result


def _fetch_json(client: httpx.Client, method: str, url: str, *, payload=None, max_bytes=MAX_RESPONSE_BYTES) -> tuple[int, dict[str, Any]]:
    deadline = monotonic() + 15.0
    with client.stream(method, url, json=payload) as response:
        if response.status_code == 404:
            return 404, {}
        if response.status_code != 200:
            raise MetadataUnavailable(f"Metadata endpoint returned HTTP {response.status_code}; redirects are not followed")
        if response.headers.get("content-encoding", "identity").casefold() not in {"", "identity"}:
            raise MetadataUnavailable("Compressed metadata is refused to bound decompression")
        declared = response.headers.get("content-length")
        if declared:
            try:
                if int(declared) > max_bytes or int(declared) < 0:
                    raise MetadataUnavailable("Metadata response exceeds the size limit")
            except ValueError as exc:
                raise MetadataUnavailable("Invalid metadata length") from exc
        media = response.headers.get("content-type", "application/json").split(";", 1)[0].casefold()
        if media != "application/json" and not media.endswith("+json"):
            raise MetadataUnavailable("Unexpected metadata content type")
        chunks = []
        total = 0
        for chunk in response.iter_bytes():
            if monotonic() > deadline:
                raise MetadataUnavailable("Metadata request exceeded the total time budget")
            total += len(chunk)
            if total > max_bytes:
                raise MetadataUnavailable("Metadata response exceeds the size limit")
            chunks.append(chunk)
        try:
            data = json.loads(b"".join(chunks), object_pairs_hook=_pairs, parse_constant=lambda _: (_ for _ in ()).throw(MetadataUnavailable("Non-finite JSON")))
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise MetadataUnavailable("Invalid metadata JSON") from exc
        if not isinstance(data, dict):
            raise MetadataUnavailable("Metadata JSON must be an object")
        return 200, data


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except ValueError:
        return None


def _dependencies(manifest: dict[str, Any]) -> dict[str, str] | None:
    merged: dict[str, str] = {}
    for kind in ("dependencies", "optionalDependencies"):
        value = manifest.get(kind, {})
        if not isinstance(value, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in value.items()):
            return None
        merged.update(value)
    return merged


def inspect_npm_package(name: str, *, version: str | None = None, previous_version: str | None = None,
                        osv: bool = False, transport: httpx.BaseTransport | None = None,
                        now: datetime | None = None) -> dict[str, Any]:
    """Return evidence, including explicit unknowns, from bounded official APIs.

    ``transport`` and ``now`` allow deterministic offline tests; production callers
    leave them unset. No arbitrary URLs, credentials, proxies, or tarballs accepted.
    A successful empty OSV result means only no known records for this version.
    """
    if not isinstance(name, str) or len(name) > 214 or _NAME.fullmatch(name) is None:
        raise ValueError("Expected an exact lowercase npm package name, optionally @scope/name")
    for requested in (version, previous_version):
        if requested is not None and (not isinstance(requested, str) or _VERSION.fullmatch(requested) is None):
            raise ValueError("Expected an exact package version, not a URL, tag, or range")
    if not isinstance(osv, bool):
        raise ValueError("osv must be boolean")
    clock = now or datetime.now(timezone.utc)
    if clock.tzinfo is None:
        raise ValueError("now must carry a timezone")
    clock = clock.astimezone(timezone.utc)
    endpoint = NPM_REGISTRY + "/" + quote(name, safe="@")
    snapshot: dict[str, Any] = {
        "package": name, "ecosystem": "npm", "source": "npm_registry",
        "source_url": endpoint, "captured_at": clock.isoformat(), "exists": None,
        "registry_checked": False, "version": version, "version_age_days": None,
        "install_scripts": None, "dependencies_added": None,
        "dependency_diff_status": "not_requested" if previous_version is None else "unavailable",
        "osv_requested": osv, "osv_status": "unavailable" if osv else "not_requested", "osv_vulnerabilities": None, "errors": [],
        "execution_performed": False,
    }
    with httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=httpx.Timeout(8.0, connect=4.0),
                      headers={"Accept": "application/json", "Accept-Encoding": "identity", "User-Agent": "ToolShield/2 metadata-inspector"}) as client:
        try:
            status, packument = _fetch_json(client, "GET", endpoint)
            snapshot["registry_checked"] = True
            if status == 404:
                snapshot["exists"] = False
                return snapshot
            if packument.get("name") != name:
                raise MetadataUnavailable("Registry response package identity mismatch")
            versions = packument.get("versions")
            times = packument.get("time")
            if not isinstance(versions, dict) or not isinstance(times, dict):
                raise MetadataUnavailable("Registry metadata lacks version/release-time maps")
            selected = version
            if selected is None:
                tags = packument.get("dist-tags")
                selected = tags.get("latest") if isinstance(tags, dict) else None
            if not isinstance(selected, str) or _VERSION.fullmatch(selected) is None:
                raise MetadataUnavailable("No exact latest version in registry metadata")
            manifest = versions.get(selected)
            snapshot["version"] = selected
            if manifest is None:
                snapshot["exists"] = False
                snapshot["errors"].append("Requested version is absent from registry metadata")
                return snapshot
            if not isinstance(manifest, dict) or manifest.get("name", name) != name or manifest.get("version", selected) != selected:
                raise MetadataUnavailable("Version manifest identity mismatch")
            snapshot["exists"] = True
            published = _timestamp(times.get(selected))
            if published is not None and published <= clock:
                snapshot["published_at"] = published.isoformat()
                snapshot["version_age_days"] = round((clock - published).total_seconds() / 86400, 4)
            else:
                snapshot["errors"].append("Version publication time is missing, invalid, or in the future")
            scripts = manifest.get("scripts", {})
            if isinstance(scripts, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in scripts.items()):
                names = sorted(k for k in scripts if k in _LIFECYCLE)
                snapshot["install_scripts"] = bool(names)
                # Do not return script bodies, which can contain injection text.
                snapshot["lifecycle_script_names"] = names
            else:
                snapshot["errors"].append("Install script metadata is malformed")
            dependencies = _dependencies(manifest)
            if dependencies is None:
                snapshot["errors"].append("Dependency metadata is malformed")
            else:
                snapshot["dependency_count"] = len(dependencies)
            if previous_version is not None:
                previous = versions.get(previous_version)
                previous_deps = _dependencies(previous) if isinstance(previous, dict) else None
                if previous_deps is None or dependencies is None:
                    snapshot["errors"].append("Requested previous-version dependency diff is unavailable")
                else:
                    snapshot["previous_version"] = previous_version
                    snapshot["dependencies_added"] = sorted(set(dependencies) - set(previous_deps))
                    snapshot["dependencies_changed"] = sorted(k for k in dependencies.keys() & previous_deps.keys() if dependencies[k] != previous_deps[k])
                    snapshot["dependency_diff_status"] = "checked"
        except (httpx.HTTPError, MetadataUnavailable) as exc:
            snapshot["exists"] = None
            snapshot["registry_checked"] = False
            snapshot["errors"].append(str(exc) if isinstance(exc, MetadataUnavailable) else f"Registry request failed: {type(exc).__name__}")
            return snapshot

        if osv:
            snapshot["osv_source"] = OSV_QUERY
            snapshot["osv_status"] = "unavailable"
            found: list[str] = []
            token: str | None = None
            try:
                for _ in range(MAX_OSV_PAGES):
                    query = {"package": {"name": name, "ecosystem": "npm"}, "version": snapshot["version"]}
                    if token is not None:
                        query["page_token"] = token
                    status, result = _fetch_json(client, "POST", OSV_QUERY, payload=query, max_bytes=1_048_576)
                    if status != 200:
                        raise MetadataUnavailable("OSV query did not succeed")
                    records = result.get("vulns", [])
                    if not isinstance(records, list) or any(not isinstance(v, dict) or not isinstance(v.get("id"), str) for v in records):
                        raise MetadataUnavailable("Malformed OSV vulnerability records")
                    found.extend(v["id"] for v in records)
                    token = result.get("next_page_token")
                    if "next_page_token" in result and (not isinstance(token, str) or len(token) > 8192):
                        raise MetadataUnavailable("Malformed OSV page token")
                    if not token:
                        snapshot["osv_status"] = "checked"
                        break
                    if not isinstance(token, str) or len(token) > 8192:
                        raise MetadataUnavailable("Malformed OSV page token")
                if token:
                    raise MetadataUnavailable("OSV pagination exceeds the bounded page limit; results are incomplete")
                snapshot["osv_vulnerabilities"] = sorted(set(found))
            except (httpx.HTTPError, MetadataUnavailable) as exc:
                # Preserve partial positive findings; unknown must never become [].
                snapshot["osv_vulnerabilities"] = sorted(set(found)) if found else None
                snapshot["errors"].append(str(exc) if isinstance(exc, MetadataUnavailable) else f"OSV request failed: {type(exc).__name__}")
    return snapshot
