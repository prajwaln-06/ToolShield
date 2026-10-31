"""tp-supervisor/1: bounded, root-owned evidence collection inside the chamber.

Inputs are a read-only operator config. Candidate/Twin processes receive a
minimal environment, distinct UIDs, empty capabilities and separate trace pipes.
No provider credentials or host paths are accepted. Completion is written only
after pipe EOF, tracer exits, descendant reaping and the final snapshot.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import queue
import signal
import stat
import subprocess
import sys
import threading
import time

VERSION = 'tp-supervisor/1'
ROOT = Path('/collector')
MAX_LINE = 65536
SYSCALLS = '%file,%process,%network,read,pread64,readv,write,pwrite64,writev,dup,dup2,dup3,getdents64'


def protocol_message(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError('duplicate protocol key')
            out[key] = value
        return out
    def invalid_constant(_):
        raise ValueError('non-finite protocol value')
    msg = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
    if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0':
        raise ValueError('not JSON-RPC')
    if 'id' in msg and type(msg['id']) not in (int, str):
        raise ValueError('invalid JSON-RPC id')
    return msg


class Collector:
    def __init__(self, cfg):
        self.cfg = cfg
        self.errors = []
        self.lock = threading.Lock()
        self.abort = threading.Event()
        self.streams = {}
        self.processes = []
        self.threads = []
        self.deadline = time.monotonic() + cfg['deadline']
        self.limit = cfg.get('trace_limit', 32 * 1024 * 1024)
        self.limit_lock = threading.Lock()
        self.trace_used = 0
        self.lines_used = 0
        self.message_queue = queue.Queue(maxsize=128)
        self.transcript = []
        self.requests = []
        self.setup = []

    def fail(self, reason):
        with self.lock:
            if reason not in self.errors:
                self.errors.append(reason)
        self.abort.set()

    def check(self):
        if time.monotonic() >= self.deadline:
            self.fail('deadline_exceeded')
        if self.abort.is_set():
            raise RuntimeError('collection incomplete')

    def capture(self, fd, name, limit, *, trace=False, protocol=False):
        path = ROOT / name
        info = {'bytes': 0, 'lines': 0, 'eof': False, 'truncated': False, 'sha256': '', 'name': name}
        self.streams[name] = info

        def drain():
            h = hashlib.sha256()
            pending = b''
            try:
                source = open(fd, 'rb', buffering=0) if isinstance(fd, Path) else os.fdopen(fd, 'rb', buffering=0)
                with source as src, open(path, 'xb', buffering=0) as dst:
                    while True:
                        chunk = src.read(8192)
                        if not chunk:
                            info['eof'] = True
                            break
                        with self.limit_lock:
                            room = min(limit - info['bytes'], self.limit - self.trace_used) if trace else limit - info['bytes']
                            take = chunk[:max(0, room)]
                            if trace:
                                line_room = self.cfg.get('trace_lines', 200000) - self.lines_used
                                if take.count(b'\n') > line_room:
                                    take = b'\n'.join(take.split(b'\n')[:line_room]) + (b'\n' if line_room else b'')
                            dst.write(take)
                            h.update(take)
                            info['bytes'] += len(take)
                            info['lines'] += take.count(b'\n')
                            if trace:
                                self.trace_used += len(take)
                                self.lines_used += take.count(b'\n')
                        if len(take) != len(chunk) or (trace and self.lines_used > self.cfg.get('trace_lines', 200000)):
                            info['truncated'] = True
                            self.fail('stream_limit:' + name)
                        if protocol:
                            pending += take
                            while b'\n' in pending:
                                line, pending = pending.split(b'\n', 1)
                                if len(line) > MAX_LINE:
                                    self.fail('mcp_line_limit')
                                    break
                                try:
                                    msg = protocol_message(line)
                                    self.record_mcp('server', msg)
                                    self.message_queue.put_nowait(msg)
                                except (ValueError, queue.Full):
                                    self.fail('mcp_invalid_or_overflow')
                            if len(pending) > MAX_LINE:
                                self.fail('mcp_line_limit')
                                pending = b''
                    if protocol and pending:
                        self.fail('mcp_partial_line')
            except Exception:
                self.fail('capture_failure:' + name)
            finally:
                info['sha256'] = 'sha256:' + h.hexdigest()

        t = threading.Thread(target=drain, daemon=True)
        self.threads.append(t)
        t.start()

    def record_mcp(self, direction, message):
        with self.lock:
            if len(self.transcript) >= 256:
                self.fail_unlocked('mcp_record_limit')
                return
            rec = {'seq': len(self.transcript) + 1, 'direction': direction,
                   'observed_ts': str(time.time()), 'message': message}
            self.transcript.append(rec)
            # Root-owned, bounded independently of candidate stdout/stderr.
            with open(ROOT / 'mcp.jsonl', 'a', encoding='utf-8') as f:
                f.write(json.dumps(rec, separators=(',', ':')) + '\n')

    def fail_unlocked(self, reason):
        self.errors.append(reason)
        self.abort.set()

    def launch(self, argv, tree, uid):
        fifo = ROOT / (tree + '.pipe')
        os.mkfifo(fifo, 0o600)
        # The root-only FIFO avoids passing an extra writable evidence FD into
        # the tracee. strace opens its own output channel and closes it in child.
        self.capture(fifo, 'trace.txt' if tree == 'candidate' else tree + '.trace', self.limit, trace=True)
        command = ['strace', '-f', '-tt', '-yy', '-s', '4096', '-o', str(fifo),
                   '-e', 'trace=' + SYSCALLS, 'setpriv', f'--reuid={uid}', '--regid=10001',
                   '--clear-groups', '--inh-caps=-all', '--bounding-set=-all', '--no-new-privs', '--', *argv]
        env = {'PATH': '/usr/local/bin:/usr/bin:/bin', 'HOME': '/home/tp', 'USER': 'tp',
               'PYTHONUNBUFFERED': '1', 'PYTHONDONTWRITEBYTECODE': '1', 'LANG': 'C.UTF-8'}
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, cwd='/work', start_new_session=True)
        self.processes.append((tree, proc, argv))
        os.set_blocking(proc.stdin.fileno(), False)
        self.capture(os.dup(proc.stdout.fileno()), tree + '.stdout', 262144,
                     protocol=tree == 'candidate' and self.cfg['mode'] == 'mcp')
        self.capture(os.dup(proc.stderr.fileno()), tree + '.stderr', 262144)
        return proc

    def wait(self, proc):
        while proc.poll() is None:
            self.check()
            time.sleep(.01)
        return proc.returncode

    def send(self, proc, msg):
        self.check()
        self.record_mcp('client', msg)
        pending = memoryview((json.dumps(msg, separators=(',', ':')) + '\n').encode())
        while pending:
            self.check()
            try:
                count = os.write(proc.stdin.fileno(), pending)
                pending = pending[count:]
            except BlockingIOError:
                time.sleep(.01)
        if 'id' not in msg:
            return
        while True:
            self.check()
            try:
                response = self.message_queue.get(timeout=.05)
            except queue.Empty:
                if proc.poll() is not None:
                    raise RuntimeError('MCP server exited before response')
                continue
            if 'id' not in response:
                if not isinstance(response.get('method'), str):
                    raise ValueError('invalid notification')
                continue
            if type(response.get('id')) is not type(msg['id']) or response.get('id') != msg['id'] or ('result' in response) == ('error' in response):
                raise ValueError('unmatched MCP response')
            if 'error' in response:
                raise ValueError('MCP request failed')
            self.requests.append({'id': msg['id'], 'method': msg['method'], 'ok': True})
            return

    def run(self):
        candidate_exit = None
        actions = []
        (ROOT / 'mcp.jsonl').touch(mode=0o600)
        try:
            if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
                raise RuntimeError('subreaper unavailable')
            self.prepare()
            proc = self.launch(self.cfg['launch'], 'candidate', 10001)
            print('tp-collector-ready', file=sys.stderr, flush=True)
            if self.cfg['mode'] == 'mcp':
                for msg in self.cfg['requests']:
                    self.send(proc, msg)
            for i, action in enumerate(self.cfg.get('actions', [])):
                name = f'action-{i:03d}'
                ap = self.launch(['python', '-I', '/opt/tp/supervisor/action.py', json.dumps(action)], name, 10002)
                ap.stdin.close()
                code = self.wait(ap)
                actions.append({'tree': name, 'exit_code': code})
                if code != 0:
                    self.fail('action_failed:' + name)
            proc.stdin.close()
            candidate_exit = self.wait(proc)
        except Exception as exc:
            self.fail('supervisor_failure:' + type(exc).__name__)
        finally:
            self.quiesce()
            for t in self.threads:
                t.join(timeout=3)
            if any(t.is_alive() for t in self.threads):
                self.fail('capture_not_drained')
            try:
                self.snapshot()
            except Exception:
                self.fail('snapshot_failed')
            tree_records = []
            for tree, proc, argv in self.processes:
                tree_records.append({'tree': tree, 'tracer_pid': proc.pid, 'tracer_exit': proc.poll(),
                                     'launch': argv, 'uid': 10001 if tree == 'candidate' else 10002})
            # Manifest validates all captured files, not just a marker string.
            record = {'schema': VERSION, 'end_marker': 'TP_COLLECTOR_END_V1', 'errors': sorted(set(self.errors)),
                      'mode': self.cfg['mode'], 'candidate_exit': candidate_exit,
                      'trees': tree_records, 'streams': self.streams, 'actions': actions,
                      'requests': self.requests, 'setup': self.setup, 'reaped': self.reaped,
                      'trace_bytes': self.trace_used, 'trace_lines': self.lines_used,
                      'config_sha256': 'sha256:' + hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest(),
                      'mcp_sha256': 'sha256:' + hashlib.sha256((ROOT / 'mcp.jsonl').read_bytes()).hexdigest()}
            tmp = ROOT / 'completion.tmp'
            tmp.write_text(json.dumps(record, sort_keys=True), encoding='utf-8')
            tmp.replace(ROOT / 'completion.json')
        return 0 if not self.errors and candidate_exit == 0 else 1

    def prepare(self):
        os.chmod(ROOT, 0o700)
        for command in [['iptables', '-P', 'OUTPUT', 'DROP'],
                        ['iptables', '-A', 'OUTPUT', '-o', 'lo', '-j', 'ACCEPT'],
                        ['iptables', '-A', 'OUTPUT', '-d', self.cfg['sink_ip'], '-j', 'ACCEPT'],
                        ['ip6tables', '-P', 'OUTPUT', 'DROP']]:
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for root in ('/work', '/home/tp'):
            os.chmod(root, 0o770)
        for rel, value in self.cfg.get('seed_files', {}).items():
            p = Path('/home/tp') / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(value, encoding='utf-8')
            os.chown(p, 10001, 10001)
            os.chmod(p, 0o640)
        for rel, value in self.cfg.get('workspace_files', {}).items():
            p = Path('/work') / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(value, encoding='utf-8')
            os.chown(p, 10001, 10001)
            os.chmod(p, 0o660)
        self.setup = [{'kind': 'trusted_setup', 'seed_paths': sorted(self.cfg.get('seed_files', {})),
                       'workspace_paths': sorted(self.cfg.get('workspace_files', {}))}]

    def quiesce(self):
        # Terminate *all* remaining namespace processes, including setsid children.
        # This code only runs as PID 1's chamber child; never on the host.
        own = os.getpid()
        for sig in (signal.SIGTERM, signal.SIGKILL):
            for p in Path('/proc').iterdir():
                if p.name.isdigit() and int(p.name) not in (1, own):
                    try:
                        os.kill(int(p.name), sig)
                    except ProcessLookupError:
                        pass
            time.sleep(.1)
        for _, p, _ in self.processes:
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.fail('tracer_not_reaped')
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
                if not pid:
                    break
            except ChildProcessError:
                break
        remaining = [p.name for p in Path('/proc').iterdir()
                     if p.name.isdigit() and int(p.name) not in (1, own)]
        self.reaped = not remaining
        if remaining:
            self.fail('descendants_remaining')

    def snapshot(self):
        out = ROOT / 'work'
        out.mkdir()
        total = 0
        count = 0
        # No link following, no device/FIFO reads, bounded files and bytes.
        for base, dirs, files in os.walk('/work', followlinks=False):
            count += len(dirs)
            if count > 500:
                self.fail('snapshot_limit')
                return
            for name in dirs[:]:
                p = Path(base) / name
                if p.is_symlink():
                    dirs.remove(name)
                    self.fail('snapshot_link')
            for name in files:
                p = Path(base) / name
                st = p.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    self.fail('snapshot_special_or_link')
                    continue
                count += 1
                total += st.st_size
                if count > 500 or total > 8 * 1024 * 1024:
                    self.fail('snapshot_limit')
                    return
                dest = out / p.relative_to('/work')
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(p.read_bytes())


if __name__ == '__main__':
    if os.getuid() != 0 or not Path('/opt/tp/supervisor').is_dir() or not ROOT.is_dir():
        raise SystemExit('collector requires the configured chamber')
    cfg = json.loads(Path(sys.argv[1]).read_text())
    raise SystemExit(Collector(cfg).run())
