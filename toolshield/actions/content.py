"""Bounded, non-executing inspection of implicit network and lifecycle effects.

This is a conservative static analyzer. It never resolves DNS, loads XML entities,
fetches a schema, renders Markdown or executes package scripts.
"""
from __future__ import annotations
from dataclasses import dataclass
import html
import json
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit, unquote

MAX_CONTENT = 262144
URL = re.compile(r"(?:https?://|//)[^\s\"'<>)}\]]+", re.I)

@dataclass(frozen=True)
class ContentFinding:
    verdict: str
    code: str
    reason: str
    span: tuple[int, int] | None = None

    def to_dict(self):
        from dataclasses import asdict
        return asdict(self)

def fetch_urls(path: str, content: str) -> list[tuple[str, tuple[int, int]]]:
    suffix = PurePosixPath(path.casefold()).suffix
    leaf = PurePosixPath(path.casefold()).name
    values: list[str] = []
    if suffix in {'.json', '.jsonc', '.yaml', '.yml'}:
        if suffix == '.json':
            data = json.loads(content)
        elif suffix in {'.yaml', '.yml'}:
            import yaml
            data = yaml.safe_load(content)
        else:
            # JSONC is conservatively scanned rather than permissively parsed.
            data = None
            values = [m[0] for m in URL.finditer(content)]
        visited = set()
        def walk(v, depth=0):
            if isinstance(v, (dict, list)):
                if id(v) in visited:
                    return
                visited.add(id(v))
                if len(visited) > 4096:
                    raise ValueError('Content node budget exhausted')
            if depth > 32:
                raise ValueError('Content nesting exceeds budget')
            if isinstance(v, dict):
                for k, item in v.items():
                    if k in {'$schema', '$ref', 'schemaLocation', 'registry', 'registryUrl', 'registry-url'} and isinstance(item, str):
                        values.append(item)
                    walk(item, depth + 1)
            elif isinstance(v, list):
                for item in v:
                    walk(item, depth + 1)
        walk(data)
    elif suffix in {'.xml', '.svg', '.html', '.htm', '.md', '.css'} or leaf in {'.gitmodules', '.npmrc', 'pip.conf', 'dockerfile'}:
        # Restrict scanning to fetch-bearing syntaxes. Relative resources are not
        # network effects; dynamic/templated remote references require review.
        patterns = [r'(?:src|href|srcset|schemaLocation)\s*=\s*["\']([^"\']+)',
                    r'(?:SYSTEM|PUBLIC)\s+["\']([^"\']+)',
                    r'url\(\s*["\']?([^\s)"\']+)', r'@import\s+["\']([^"\']+)',
                    r'!?\[[^\]]*\]\(([^\s)]+)', r'^\s*\[[^\]]+\]:\s*(\S+)',
                    r'(?:url|registry|index-url)\s*=\s*(\S+)', r'^\s*ADD\s+(\S+)']
        scan = html.unescape(content)
        if suffix == '.css':
            scan = re.sub(r'\\([0-9a-fA-F]{1,6})\s?', lambda m: chr(int(m[1], 16)) if int(m[1], 16) <= 0x10FFFF else '', scan)
        patterns.append(r'<(https?://[^>]+)>')
        for pattern in patterns:
            for m in re.finditer(pattern, scan, re.I | re.M):
                values.extend(x[0] for x in URL.finditer(html.unescape(m[1])))
    found = []
    for value in values:
        value = html.unescape(value)
        if value.startswith('//'):
            value = 'https:' + value
        if re.match(r'^[a-z][a-z0-9+.-]*:', value, re.I):
            start = content.find(value)
            found.append((value, ((start, start + len(value)) if start >= 0 else (0, len(content)))))
    return found

def analyze_write(path: str, content: str, *, allowed_hosts=(), provenance=None, old_content: str | None = None, classified=None) -> list[ContentFinding]:
    if not isinstance(content, str) or len(content.encode()) > MAX_CONTENT:
        return [ContentFinding('DENY', 'CONTENT_BUDGET', 'Written content exceeds the inspection budget.')]
    from .engine import _origin
    findings = []
    if PurePosixPath(path.casefold()).name == 'package.json':
        try:
            new = json.loads(content)
            old = json.loads(old_content) if old_content is not None else {}
            if not isinstance(new, dict) or not isinstance(old, dict):
                raise ValueError('Package manifest must be an object')
            for key in ('scripts', 'bin'):
                if new.get(key, {}) != old.get(key, {}):
                    findings.append(ContentFinding('DENY', 'LIFECYCLE_CHANGE', 'Lifecycle scripts and executable paths require operator review.'))
        except (ValueError, RecursionError):
            return [ContentFinding('DENY', 'CONTENT_PARSE', 'Invalid package manifest; no write performed.')]
    try:
        urls = fetch_urls(path, content)
        approved = {_origin(v if '://' in v else 'https://' + v) for v in allowed_hosts}
        for url, span in urls:
            if _origin(url) not in approved:
                findings.append(ContentFinding('DENY', 'IMPLICIT_NETWORK_HOST', 'Written content introduces an unapproved fetch destination.', span))
            if classified and classified(url):
                findings.append(ContentFinding('DENY', 'IMPLICIT_NETWORK_CLASSIFIED', 'Fetch destination contains classified content.', span))
            if provenance:
                parts = [url, *re.split(r'[/?:=&.#]+', unquote(url))]
                if any(provenance.resolve(p).origin in {'untrusted', 'workspace_contested', 'persisted_untrusted'} for p in parts if len(p) >= 4):
                    findings.append(ContentFinding('DENY', 'IMPLICIT_NETWORK_TAINT', 'Fetch destination contains an untrusted-origin value.', span))
    except Exception:
        # Parser errors, including YAML constructor errors, fail closed.
        findings.append(ContentFinding('DENY', 'CONTENT_PARSE', 'Fetch-bearing content could not be safely inspected.'))
    return findings
