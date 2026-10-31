"""Host endpoint of tp-chamber-rpc/1. No candidate is ever launched on the host.

Only the fixed Docker chamber command reaches this adapter. Gemini clients
stay in the caller; the RPC carries MCP messages/actions, never credentials.
This is an examination transport, not M4's production passport gateway.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time

from toolshield.passport.dockercli import Result, _prefix


class TransportError(RuntimeError):
    pass


class ChamberSession:
    def __init__(self, proc, deadline):
        self.proc, self.deadline = proc, deadline
        self.queue = queue.Queue(maxsize=64)
        self.serial = 0
        self.mcp_serial = 100
        self.finished = False
        self.error = None
        self.report = {}
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.ready = self.receive()
        if self.ready.get('kind') != 'ready':
            raise TransportError('chamber did not initialize RPC')

    @property
    def remaining(self):
        return max(0, self.deadline - time.monotonic())

    def _read(self):
        try:
            while True:
                line = self.proc.stdout.readline(262145)
                if not line:
                    break
                if len(line) > 262144 or not line.endswith(b'\n'):
                    raise ValueError('RPC line exceeds bound')
                msg = json.loads(line)
                if msg.get('schema') != 'tp-chamber-rpc/1':
                    raise ValueError('wrong RPC version')
                self.queue.put_nowait(msg)
        except Exception as exc:
            self.error = type(exc).__name__
        finally:
            if self.error is None: self.error = 'rpc_eof'

    def receive(self):
        while self.remaining:
            try:
                return self.queue.get(timeout=min(.05, self.remaining))
            except queue.Empty:
                if self.error: raise TransportError(self.error)
        raise TransportError('chamber RPC deadline exceeded')

    def call(self, op, **params):
        if self.finished or not self.remaining:
            raise TransportError('chamber no longer accepts work')
        self.serial += 1
        raw = json.dumps({'schema': 'tp-chamber-rpc/1', 'id': self.serial, 'op': op, **params},
                         separators=(',', ':')).encode() + b'\n'
        if len(raw) > 32768: raise TransportError('RPC input exceeds bound')
        self.proc.stdin.write(raw)
        self.proc.stdin.flush()
        response = self.receive()
        if response.get('id') != self.serial or response.get('kind') != 'result':
            raise TransportError('RPC correlation mismatch')
        if op == 'finish': self.finished = True
        return response['result']

    def mcp(self, method, params=None):
        self.mcp_serial += 1
        return self.call('mcp', message={'jsonrpc': '2.0', 'id': self.mcp_serial,
                                        'method': method, 'params': params or {}})

    def action(self, name, arguments):
        return self.call('action', action={'name': name, 'arguments': arguments})


def run(docker, args, *, timeout, driver):
    flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith('DOCKER_')}
    proc = subprocess.Popen([*_prefix(docker.executable), *args], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, creationflags=flags)
    deadline = time.monotonic() + timeout
    log = bytearray()
    timed_out = threading.Event()

    def diagnostics():
        while True:
            chunk = proc.stderr.read(8192)
            if not chunk: return
            log.extend(chunk[:max(0, 262144 - len(log))])
    reader = threading.Thread(target=diagnostics, daemon=True)
    reader.start()

    def watchdog():
        try:
            proc.wait(timeout=max(.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out.set(); proc.kill()
            name = args[args.index('--name') + 1]
            docker.run(['stop', '-t', '1', name], timeout=10)
    watcher = threading.Thread(target=watchdog, daemon=True)
    watcher.start()
    report = {}
    session = None
    try:
        session = ChamberSession(proc, deadline - 15)
        driver(session)
        report = session.report
        if not session.finished: session.call('finish')
    except Exception as exc:
        report = {**(session.report if session is not None else {}),
                  'error_type': type(exc).__name__, 'complete': False}
        # Closing the trusted channel is a collector error, not a clean exit.
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=max(.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out.set(); proc.kill(); proc.wait(timeout=5)
        reader.join(timeout=2)
        if session is not None: session.reader.join(timeout=2)
    return Result(proc.returncode, log.decode('utf-8', 'replace'), timed_out.is_set()), report
