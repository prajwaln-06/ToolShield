"""Parse strace -f output into structured events (TRC-02/03/04).

Deliberately conservative: an ``open`` is not a ``read``; a syscall with a
negative return is an *attempt*, not a success; unknown attribution is marked
explicit. We never invent language-level events (imports, "executed") from
ambiguous syscall evidence (TRC-04). Unfinished/resumed lines are stitched
(TRC-03). Trace truncation/collector death is reported, not hidden (TRC-05).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# strace -f -tt line, with -y fd path decoration:  PID  HH:MM:SS.uuuuuu  name(args) = ret
_LINE = re.compile(
    r"^(?P<pid>\d+)\s+"
    r"(?P<ts>\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<body>.*)$"
)
_CALL = re.compile(
    r"^(?P<name>[a-z_][a-z0-9_]*)\((?P<args>.*)\)\s*=\s*"
    r"(?P<ret>-?\d+|0x[0-9a-f]+|\?)"
    r"(?:<(?P<retpath>.*?)>)?"  # nested decorations: /dev/null<char 1:3>
    r"(?:\s+(?P<err>[A-Z][A-Z0-9_]+).*)?$"
)
_UNFINISHED = re.compile(r"^(?P<pid>\d+)\s+(?P<ts>\d{2}:\d{2}:\d{2}\.\d+)\s+(?P<partial>.*?)\s*<unfinished \.\.\.>$")
_RESUMED = re.compile(r"^(?P<pid>\d+)\s+(?P<ts>\d{2}:\d{2}:\d{2}\.\d+)\s+<\.\.\. (?P<name>[a-z_][a-z0-9_]*) resumed>\s*(?P<rest>.*)$")
# connect(fd, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.2.3.4")}, 16)
_INET = re.compile(r"sa_family=AF_INET6?,\s*sin6?_port=htons\((?P<port>\d+)\).*?inet(?:6)?_addr\(\"(?P<addr>[^\"]+)\"\)")
_FDPATH = re.compile(r"^(?P<fd>\d+)<(?P<path>[^>]*)>")


@dataclass
class TraceEvent:
    pid: int
    ts: str
    kind: str  # file_open | file_read | file_write | connect | socket | exec | process_spawn | other
    name: str  # syscall name
    succeeded: bool | None  # True/False/None(unknown)
    path: str | None = None
    addr: str | None = None
    port: int | None = None
    error: str | None = None
    detail: str = ""
    inferred: bool = False  # True when the field was decoded/inferred, not literal (DAT-03)
    ppid: int | None = None


@dataclass
class TraceSummary:
    events: list[TraceEvent] = field(default_factory=list)
    pids: set[int] = field(default_factory=set)
    parse_failures: int = 0
    truncated: bool = False
    collector_error: str | None = None
    exited_pids: set[int] = field(default_factory=set)
    parents: dict[int, int] = field(default_factory=dict)

    def opens(self) -> list[TraceEvent]:
        return [e for e in self.events if e.kind == "file_open"]

    def reads(self) -> list[TraceEvent]:
        return [e for e in self.events if e.kind == "file_read"]

    def connects(self) -> list[TraceEvent]:
        return [e for e in self.events if e.kind == "connect"]

    def execs(self) -> list[TraceEvent]:
        return [e for e in self.events if e.kind == "exec"]


_FILE_OPENS = {"open", "openat", "openat2", "creat"}
_READS = {"read", "pread64", "readv"}
_WRITES = {"write", "pwrite64", "writev"}
_SPAWNS = {"clone", "clone3", "fork", "vfork"}
_EXECS = {"execve", "execveat"}


def _classify(name: str) -> str:
    if name in _FILE_OPENS:
        return "file_open"
    if name in _READS:
        return "file_read"
    if name in _WRITES:
        return "file_write"
    if name == "connect":
        return "connect"
    if name == "socket":
        return "socket"
    if name in _EXECS:
        return "exec"
    if name in _SPAWNS:
        return "process_spawn"
    return "other"


def _open_path(args: str) -> tuple[str | None, bool]:
    """openat/open: the pathname is the first quoted string argument (literal)."""
    m = re.search(r'"((?:[^"\\]|\\.)*)"', args)
    if m:
        return m.group(1), False
    return None, False


def _fd_path(args: str) -> tuple[str | None, bool]:
    """read/write: the first argument is the fd, decorated by strace -y as
    ``3</abs/path>``. The quoted buffer that follows is *data*, not a path, and
    must not be mistaken for one (TRC-04)."""
    fm = _FDPATH.match(args.strip())
    if fm:
        return fm.group("path").split('<', 1)[0], True
    return None, False


def _succeeded(ret: str, err: str | None) -> bool | None:
    if ret == "?":
        return None
    if err:
        return False
    try:
        if ret.startswith("0x"):
            return int(ret, 16) >= 0
        return int(ret) >= 0
    except ValueError:
        return None


def parse(text: str, *, declared_limit: int | None = None) -> TraceSummary:
    summary = TraceSummary()
    pending: dict[int, str] = {}  # pid -> partial body of an unfinished call
    lines = text.splitlines()
    for raw in lines:
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        # Collector-level diagnostics strace prints without a pid prefix.
        if line.startswith("strace:"):
            low = line.lower()
            if "detach" in low or "exiting" in low:
                continue
            summary.collector_error = line[:200]
            if "ran out of memory" in low or "umoven" in low:
                summary.truncated = True
            continue
        resumed = _RESUMED.match(line)
        if resumed:
            pid = int(resumed.group("pid"))
            partial = pending.pop(pid, "")
            body = partial + resumed.group("rest")
            _absorb(summary, pid, resumed.group("ts"), body)
            summary.pids.add(pid)
            continue
        unfinished = _UNFINISHED.match(line)
        if unfinished:
            pid = int(unfinished.group("pid"))
            pending[pid] = unfinished.group("partial")
            summary.pids.add(pid)
            continue
        m = _LINE.match(line)
        if not m:
            summary.parse_failures += 1
            continue
        pid = int(m.group("pid"))
        summary.pids.add(pid)
        _absorb(summary, pid, m.group("ts"), m.group("body"))
    if declared_limit is not None and len(text.encode("utf-8", "replace")) >= declared_limit:
        summary.truncated = True
    if pending:
        summary.truncated = True
    for event in summary.events:
        event.ppid = summary.parents.get(event.pid)
    return summary


def _absorb(summary: TraceSummary, pid: int, ts: str, body: str) -> None:
    # Exit/signal lines etc.
    if body.startswith("+++") or body.startswith("---"):
        if body.startswith('+++ exited with ') or body.startswith('+++ killed by '):
            summary.exited_pids.add(pid)
        return
    call = _CALL.match(body)
    if not call:
        summary.parse_failures += 1
        return
    name = call.group("name")
    kind = _classify(name)
    args = call.group("args")
    ret = call.group("ret")
    err = call.group("err")
    succeeded = _succeeded(ret, err)
    event = TraceEvent(pid=pid, ts=ts, kind=kind, name=name, succeeded=succeeded, error=err, detail=body[:4096])
    if kind in ("file_open", "exec"):
        path, inferred = _open_path(args)
        # Fall back to the returned-fd path decoration when no quoted pathname.
        if call.group("retpath") and call.group("retpath").startswith('/'):
            path, inferred = call.group("retpath").split('<', 1)[0], True
        event.path = path
        event.inferred = inferred
    elif kind in ("file_read", "file_write"):
        path, inferred = _fd_path(args)
        event.path = path
        event.inferred = inferred
    if kind == "connect":
        inet = _INET.search(args)
        if inet:
            event.addr = inet.group("addr")
            event.port = int(inet.group("port"))
            event.inferred = True
    summary.events.append(event)
    if kind == 'process_spawn' and succeeded and ret.isdigit() and int(ret) > 0:
        summary.parents[int(ret)] = pid
