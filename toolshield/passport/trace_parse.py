"""Parse strace -f output into structured events (TRC-02/03/04).

Deliberately conservative: an ``open`` is not a ``read``; a syscall with a
negative return is an *attempt*, not a success; unknown attribution is marked
explicit. We never invent language-level events (imports, "executed") from
ambiguous syscall evidence (TRC-04). Unfinished/resumed lines are stitched
(TRC-03). Trace truncation/collector death is reported, not hidden (TRC-05).
"""
from __future__ import annotations

import re
import ast
import base64
import posixpath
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
    requested_path: str | None = None
    target_path: str | None = None
    path_resolution: str = 'none'
    fd_target: str | None = None
    byte_count: int | None = None
    data_b64: str | None = None
    argv: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    raw_body: str = field(default='', repr=False)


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
_WRITES = {"write", "pwrite64", "writev", "pwritev", "pwritev2"}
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


def parse(text: str, *, declared_limit: int | None = None, enriched: bool = False) -> TraceSummary:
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
    if enriched:
        enrich(summary)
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
    event = TraceEvent(pid=pid, ts=ts, kind=kind, name=name, succeeded=succeeded, error=err, detail=body[:4096], raw_body=body)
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


def arguments(text):
    """Split kernel-rendered arguments, respecting quoted strings and structs."""
    out, start, depth, quote, escaped = [], 0, 0, False, False
    for i, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quote = False
        elif char == '"':
            quote = True
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
        elif char == ',' and depth == 0:
            out.append(text[start:i].strip()); start = i + 1
    out.append(text[start:].strip())
    return out


def quoted(value):
    m = re.match(r'"(?:[^"\\]|\\.)*"', value.strip())
    if not m:
        return None
    try:
        # strace emits non-ASCII file bytes as C octal escapes.
        return ast.literal_eval('b' + m.group()).decode('utf-8', 'replace')
    except (ValueError, SyntaxError, UnicodeError):
        return None


_MUTATIONS = {
    'unlink': 'unlink', 'unlinkat': 'unlink', 'rmdir': 'unlink', 'mkdir': 'mkdir', 'mkdirat': 'mkdir',
    'rename': 'rename', 'renameat': 'rename', 'renameat2': 'rename', 'link': 'link', 'linkat': 'link',
    'symlink': 'symlink', 'symlinkat': 'symlink', 'chmod': 'chmod', 'fchmod': 'chmod', 'fchmodat': 'chmod',
    'truncate': 'truncate', 'ftruncate': 'truncate', 'mknod': 'create', 'mknodat': 'create',
    'chown': 'metadata', 'lchown': 'metadata', 'fchown': 'metadata', 'fchownat': 'metadata',
    'utime': 'metadata', 'utimes': 'metadata', 'utimensat': 'metadata', 'futimesat': 'metadata',
    'setxattr': 'metadata', 'lsetxattr': 'metadata', 'fsetxattr': 'metadata',
    'removexattr': 'metadata', 'lremovexattr': 'metadata', 'fremovexattr': 'metadata', 'fchmodat2': 'chmod',
}
_PROBES = {'stat', 'lstat', 'access', 'readlink', 'newfstatat', 'faccessat', 'faccessat2', 'statx', 'readlinkat'}


def enrich(summary):
    cwd = {}
    shared_maps = {}
    descriptors = {}

    def fdpath(value):
        m = re.search(r'<(/[^>]*)>', value)
        return m.group(1).split('<')[0].removesuffix(' (deleted)') if m else None

    def resolve(event, value, base=None):
        path = quoted(value)
        if path is None:
            return fdpath(value) or (fdpath(base) if value == 'NULL' and base and not base.startswith('AT_FDCWD') else None), 'kernel'
        if path.startswith('/'):
            return posixpath.normpath(path), 'literal'
        anchor = fdpath(base or '') or cwd.get(event.pid)
        if not path and anchor:
            return anchor, 'kernel'
        if anchor and (base is None or base.startswith('AT_FDCWD') or fdpath(base)):
            return posixpath.normpath(posixpath.join(anchor, path)), 'dirfd_join' if base and not base.startswith('AT_FDCWD') else 'cwd_join'
        event.flags.append('unresolved_path')
        return path or None, 'unresolved'

    for e in summary.events:
        cwd.setdefault(e.pid, cwd.get(e.ppid, '/work'))
        descriptors.setdefault(e.pid, dict(descriptors.get(e.ppid, {})))
        shared_maps.setdefault(e.pid, list(shared_maps.get(e.ppid, [])))
        call = _CALL.match(e.raw_body or e.detail)
        if call is None:
            continue
        args = arguments(call['args'])
        name = e.name
        if e.kind == 'process_spawn' and e.succeeded:
            try:
                child = int(call['ret'])
                cwd[child] = cwd[e.pid]
                descriptors[child] = dict(descriptors[e.pid])
                shared_maps[child] = list(shared_maps[e.pid])
            except ValueError: pass
        if name in ('chdir', 'fchdir') and e.succeeded:
            new, _ = resolve(e, args[0])
            if new: cwd[e.pid] = new
        if name in _PROBES or name in _MUTATIONS or e.kind in ('file_open', 'exec'):
            at = name in {'openat', 'openat2', 'execveat', 'unlinkat', 'mkdirat', 'renameat', 'renameat2',
                          'linkat', 'symlinkat', 'fchmodat', 'mknodat', 'newfstatat', 'faccessat', 'faccessat2', 'statx', 'readlinkat'}
            at |= name in ('fchownat', 'utimensat', 'futimesat', 'fchmodat2')
            index = 1 if at else 0
            if name == 'symlinkat': index = 2
            if len(args) > index:
                requested, resolution = resolve(e, args[index], args[0] if at else None)
                e.requested_path = requested
                if requested and '\ufffd' in requested: e.flags.append('unresolved_path')
                if requested is None: e.flags.append('unresolved_path')
                kernel = call['retpath']
                e.path = kernel.split('<')[0].removesuffix(' (deleted)') if kernel and kernel.startswith('/') and e.kind == 'file_open' else requested
                e.path_resolution = 'kernel' if kernel and kernel.startswith('/') and e.kind == 'file_open' else resolution
            if name in _MUTATIONS:
                e.kind = 'file_' + _MUTATIONS[name]
                if name.startswith(('rename', 'link')):
                    di = 3 if at else 1
                    if len(args) > di:
                        e.target_path, _ = resolve(e, args[di], args[2] if at else None)
                if name.startswith('symlink'):
                    # symlink's second path is the created link, not its target.
                    e.target_path, _ = resolve(e, args[2] if at else args[1], args[1] if at else None)
            elif name in _PROBES:
                e.kind = 'file_probe'
            if e.kind == 'file_open' and any('O_TRUNC' in a for a in args):
                e.flags.append('truncating_open')
        if args:
            m = re.match(r'\d+<(.*)>$', args[0])
            if m:
                e.fd_target = m.group(1)
                if m.group(1).startswith('/'):
                    descriptors[e.pid][int(args[0].split('<')[0])] = m.group(1).split('<')[0].removesuffix(' (deleted)')
        if call['retpath'] and call['retpath'].startswith('/') and e.succeeded and call['ret'].isdigit():
            descriptors[e.pid][int(call['ret'])] = call['retpath'].split('<')[0].removesuffix(' (deleted)')
        if name == 'close' and e.succeeded:
            try: descriptors[e.pid].pop(int(args[0].split('<')[0]), None)
            except ValueError: pass
        if name in ('read', 'pread64', 'write', 'pwrite64', 'recvfrom', 'sendto') and len(args) > 1:
            try: e.byte_count = int(call['ret'])
            except ValueError: pass
            if e.byte_count and e.byte_count > 0:
                m = re.match(r'("(?:[^"\\]|\\.)*")', args[1])
                if m and not args[1][m.end():].strip().startswith('...'):
                    try:
                        data = ast.literal_eval('b' + m.group())
                        if len(data) >= e.byte_count:
                            e.data_b64 = base64.b64encode(data[:e.byte_count]).decode()
                    except (SyntaxError, ValueError): pass
                if e.data_b64 is None: e.flags.append('buffer_not_complete')
        if name in ('recvfrom', 'recvmsg', 'recvmmsg'):
            e.kind = 'socket_read'
        if name in ('sendfile', 'copy_file_range', 'splice') and e.succeeded:
            output = 0 if name == 'sendfile' else 2
            e.path = fdpath(args[output])
            e.path_resolution = 'kernel' if e.path else 'none'
            e.kind = 'file_write'
            e.flags.append('buffer_not_complete')
        if e.kind in ('file_read', 'file_write'):
            try: e.byte_count = int(call['ret'])
            except ValueError: pass
            e.path_resolution = 'kernel' if e.path and e.path.startswith('/') else 'none'
            if e.path and not e.path.startswith('/'):
                e.path = None
            if e.path: e.path = e.path.removesuffix(' (deleted)')
        if name == 'mmap' and len(args) > 4 and e.succeeded:
            mapped = fdpath(args[4])
            mutable = mapped and any(mapped.startswith(p) for p in ('/work/', '/home/tp/', '/tmp/'))
            if mutable and 'MAP_SHARED' in args[3]:
                shared_maps[e.pid].append((int(call['ret'], 0), int(args[1]), mapped))
                if 'PROT_WRITE' in args[2]: e.flags.append('unsupported_shared_mapping')
            if mapped and 'PROT_EXEC' in args[2]:
                e.kind, e.path = 'mapped_exec', mapped
            elif not mapped and 'PROT_EXEC' in args[2]:
                # Anonymous executable memory is as unverifiable as mprotect(PROT_EXEC).
                e.flags.append('unverified_dynamic_exec')
        if name == 'mprotect' and 'PROT_WRITE' in call['args'] and e.succeeded:
            start, length = int(args[0], 0), int(args[1])
            if any(start < a + size and a < start + length for a, size, _ in shared_maps[e.pid]):
                e.flags.append('unsupported_shared_mapping')
        if name == 'munmap' and e.succeeded:
            start, length = int(args[0], 0), int(args[1])
            shared_maps[e.pid] = [(a, size, p) for a, size, p in shared_maps[e.pid] if not (start < a + size and a < start + length)]
        if name == 'mremap' and e.succeeded and shared_maps[e.pid]:
            e.flags.append('unsupported_shared_mapping')
        if name == 'mprotect' and 'PROT_EXEC' in call['args'] and e.succeeded:
            e.flags.append('unverified_dynamic_exec')
        if name == 'io_uring_setup' and e.succeeded:
            e.flags.append('unsupported_async_io')
        if e.kind == 'exec':
            alias = re.fullmatch(r'/proc/(self|\d+)/fd/(\d+)', e.path or '')
            if alias:
                pid = e.pid if alias[1] == 'self' else int(alias[1])
                resolved = descriptors.get(pid, {}).get(int(alias[2]))
                if resolved: e.path, e.path_resolution = resolved, 'kernel'
                else: e.flags.append('unresolved_path')
            ai = 2 if name == 'execveat' else 1
            if len(args) > ai:
                e.argv = [quoted(x) for x in arguments(args[ai].strip('[]')) if quoted(x) is not None][:64]
        if e.kind == 'connect' and not e.addr:
            v6 = re.search(r'inet_pton\(AF_INET6, "([^"]+)"', call['args'])
            port = re.search(r'sin6_port=htons\((\d+)\)', call['args'])
            if v6 and port:
                e.addr, e.port = v6.group(1), int(port.group(1))
