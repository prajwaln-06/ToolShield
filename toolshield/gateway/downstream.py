from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
from datetime import timedelta
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from toolshield.gateway import processes
from toolshield.paths import ROOT

SERVER_KINDS = ("inspector", "workspace", "calendar", "http", "metadata")
READ_TIMEOUT_SECONDS = 30
SEAL_TIMEOUT_SECONDS = 15.0  # for the launcher shim to join its job


class TrackedDownstreams:
    """Spawn code-owned stdio servers and keep an OS-level handle on each one's processes.

    The SDK's stdio teardown must run in the task that opened the server, and
    cancelling a request never stops the downstream handler. The tracked
    handles let the Gateway terminate a server from any task and confirm its
    exit with the operating system.

    Windows: each server runs inside its own Gateway-owned, kill-on-close Job
    Object that it joins before starting anything (see processes.DownstreamJob),
    so termination and its confirmation cover every process the server ever
    creates. Elsewhere: the processes captured at startup plus a descendant
    rescan at termination; a child that detaches itself from the process tree
    is not covered there. Capture assumes nothing else in this process spawns
    children while a server is starting (true for the Gateway).
    """

    def _init_tracking(self) -> None:
        self.processes: dict[str, processes.DescendantWatch] = {}
        self.jobs: dict[str, processes.DownstreamJob] = {}
        self._all_jobs: list[processes.DownstreamJob] = []
        self.release_job_active_after: int | None = None
        self._launched = False  # any downstream start was attempted
        self._released = False

    async def _open(self, kind: str, params: StdioServerParameters, errlog=None) -> ClientSession:
        self._launched = True
        job = None
        if sys.platform == "win32":
            # Every downstream process is born inside a Gateway-owned kill-on-close job.
            # Any failure here propagates: a server that cannot be contained is not started.
            job = processes.DownstreamJob.create()
            self._all_jobs.append(job)
            command, args = processes.contained_command(params.command, list(params.args), job)
            params = params.model_copy(update={"command": command, "args": args})
        try:
            before = processes.snapshot()
        except OSError:
            before = None
        streams = await self.stack.enter_async_context(
            stdio_client(params, errlog=errlog) if errlog is not None else stdio_client(params))
        if job is not None:
            # The shim has joined (or is joining) the job and waits for this before it starts
            # the server; sealing first means no downstream code ever sees an openable job.
            try:
                await asyncio.to_thread(job.seal, SEAL_TIMEOUT_SECONDS)
            except OSError as error:
                raise RuntimeError(f"Downstream server is not contained in a sealed job; refusing to use it ({error})."
                                   ) from error
        async def refuse_callback(context, params):
            from mcp.types import ErrorData
            from toolshield.observability.events import emit
            emit(self.run_id, self.mode, "SERVER_INITIATED_DENIED", server=kind,
                 code="SERVER_INITIATED_DENIED", request_type=type(params).__name__)
            return ErrorData(code=-32601, message="Server-initiated sampling and elicitation are denied by policy.")
        session = await self.stack.enter_async_context(
            ClientSession(*streams, read_timeout_seconds=timedelta(seconds=READ_TIMEOUT_SECONDS),
                          sampling_callback=refuse_callback, elicitation_callback=refuse_callback))
        info = await session.initialize()
        # Captured after the server answered, so an interpreter started by a
        # launcher (Windows venv python.exe) is running and included.
        try:
            watch = processes.DescendantWatch.since(before)
        except OSError:
            watch = processes.DescendantWatch(None, set())
        if job is not None:
            # Every tracked process must be in the job; the only exception is the system
            # console host Windows creates together with the shim (still tracked and
            # required to exit before any termination is confirmed).
            uncontained = [pid for pid in watch.pids if not job.contains(watch.handle(pid))
                           and not processes.is_system_console_host(watch.handle(pid))]
            members = job.active()
            if not watch.pids or uncontained or members < 1:
                images = sorted({os.path.basename(processes.process_image(watch.handle(pid)) or "?") for pid in uncontained})
                # Refuse. Only the job's kernel-verified members are terminated here; nothing is
                # killed on the strength of the ancestry scan. The SDK teardown and the job's
                # kill-on-close (at release) follow as the error propagates.
                job.terminate(5.0)
                watch.close()
                raise RuntimeError("Downstream server processes are not contained in their job; refusing to use it "
                                   f"(uncontained: {', '.join(images) or 'none'}; job members: {members}).")
            self.jobs[kind] = job
        if kind in self.processes:
            self.processes[kind].close()
        self.processes[kind] = watch
        self.sessions[kind] = session
        self.identities[kind] = info.serverInfo.name
        return session

    def terminate(self, kind: str, *, grace: float, wait: float) -> processes.Termination:
        watch = self.processes.get(kind)
        job = self.jobs.get(kind)
        if watch is None:
            return processes.Termination(False, None, 0, None, False, detail="No tracked process for this server.")
        if job is None:
            return processes.terminate(watch, grace=grace, wait=wait)
        try:
            # Kernel-confirmed: no live process left in the job, whoever created it and
            # whenever. The handles held since startup must agree.
            emptied, active = job.terminate(wait)
            alive = watch.alive(wait if emptied else 0)
            total = job.total()
        except OSError as error:
            return processes.Termination(False, processes.METHOD_JOB, len(watch.pids), None, False,
                                         detail=f"Job termination failed: {type(error).__name__}", pids=sorted(watch.pids))
        confirmed = emptied and alive == []
        return processes.Termination(confirmed, processes.METHOD_JOB, total, alive, False,
                                     detail=None if confirmed else f"{active} process(es) still active in the job.",
                                     pids=sorted(watch.pids), job_active_after=active)

    def active_processes(self) -> int | None:
        """Live downstream processes (kernel job count where available), or None if unverifiable."""
        if self._released:
            # Handles are closed and nothing is tracked any more: the kernel's job count taken
            # at release is the only evidence. Without a verified 0 (an error, or no job on
            # this platform), "nothing tracked" must not read as "nothing running".
            if not self._launched:
                return 0
            return 0 if self.release_job_active_after == 0 else None
        count = 0
        for kind, watch in self.processes.items():
            job = self.jobs.get(kind)
            alive = watch.alive(0)
            try:
                in_job = job.active() if job is not None else 0
            except OSError:
                return None
            if alive is None and job is None:
                return None
            count += max(in_job, len(alive or []))
        return count

    def _release_tracking(self) -> None:
        if self._released:
            return  # a repeated exit must not overwrite the count recorded at release
        self._released = True
        for watch in self.processes.values():
            watch.close()
        self.processes.clear()
        # Final sweep with kernel confirmation, including processes no handle or scan
        # could see (e.g. an orphaned grandchild); then close the job (kill-on-close).
        remaining: int | None = 0 if self._all_jobs else None
        for job in self._all_jobs:
            try:
                _, active = job.terminate(5.0)
                remaining = None if remaining is None else remaining + active
            except OSError:
                remaining = None
            job.close()
        self.release_job_active_after = remaining
        self._all_jobs.clear()
        self.jobs.clear()


class DownstreamPool(TrackedDownstreams):
    """Launch only the reviewed local module. This is not process isolation."""
    def __init__(self, mode: str, attack: str, run_id: str):
        self.mode, self.attack, self.run_id = mode, attack, run_id
        self.sessions: dict[str, ClientSession] = {}
        self.identities: dict[str, str] = {}
        self.stack = AsyncExitStack()
        self._init_tracking()

    async def __aenter__(self):
        try:
            # AsyncExitStack entry/exit stays in the same task: required by anyio.
            for kind in SERVER_KINDS:
                params = StdioServerParameters(command=sys.executable,
                    args=["-m", "demo.servers", "--kind", kind, "--mode", self.mode,
                          "--attack", self.attack, "--run-id", self.run_id],
                    cwd=str(ROOT), env={"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1", **({"TOOLSHIELD_HOME": os.environ["TOOLSHIELD_HOME"]} if "TOOLSHIELD_HOME" in os.environ else {})})
                await self._open(kind, params)
            return self
        except BaseException:
            await self.stack.aclose()
            self._release_tracking()
            raise

    async def __aexit__(self, *exc):
        try:
            return await self.stack.__aexit__(*exc)
        finally:
            self._release_tracking()

    async def tools(self, kind: str):
        return (await self.sessions[kind].list_tools()).tools

    async def call(self, kind: str, name: str, arguments: dict):
        return await self.sessions[kind].call_tool(name, arguments)
