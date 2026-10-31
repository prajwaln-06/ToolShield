"""Host verification and normalization for the tp-supervisor/1 wire contract.

The completion record is a root-owned container artifact, not a self-report
from the candidate. Its hashes are checked against all copied raw streams.
The outer evidence manifest binds the verified record and normalized events.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from toolshield.passport import trace_parse
from toolshield.passport.models import TraceEvent

BACKEND = 'supervisor-v1'
V2_BACKEND = 'supervisor-v2'
VERSION = 'tp-supervisor/1'


def validate_plan(spec):
    from toolshield.passport.detonate import SpecError, _safe_rel
    if spec.protocol not in ('process', 'mcp', 'interactive_mcp'):
        raise SpecError('unsupported protocol')
    from toolshield.passport.profiles import validate
    try: validate(spec.profile)
    except ValueError as exc: raise SpecError(str(exc)) from None
    if type(spec.max_calls) is not int or not 2 <= spec.max_calls <= 48:
        raise SpecError('invalid chamber call budget')
    if not isinstance(spec.sink_responses, list) or len(spec.sink_responses) > 8:
        raise SpecError('invalid controlled sink fixtures')
    for fx in spec.sink_responses:
        if (not isinstance(fx, dict) or set(fx) - {'host', 'path_prefix', 'text', 'json', 'status'} or
                not isinstance(fx.get('host'), str) or not fx['host'].endswith('.example') or
                len(json.dumps(fx).encode()) > 8192 or fx.get('status', 200) not in (200, 400, 404)):
            raise SpecError('invalid controlled sink fixture')
    if not isinstance(spec.trace_limit, int) or not 1024 <= spec.trace_limit <= 32 * 1024 * 1024:
        raise SpecError('invalid trace byte limit')
    if not isinstance(spec.trace_lines, int) or not 10 <= spec.trace_lines <= 200000:
        raise SpecError('invalid trace line limit')
    if not isinstance(spec.requests, list) or len(spec.requests) > 48:
        raise SpecError('invalid MCP request plan')
    ids = set()
    for msg in spec.requests:
        if not isinstance(msg, dict) or set(msg) - {'jsonrpc', 'id', 'method', 'params'} or msg.get('jsonrpc') != '2.0':
            raise SpecError('invalid MCP request')
        if not isinstance(msg.get('method'), str) or not isinstance(msg.get('params', {}), dict):
            raise SpecError('invalid MCP method/params')
        if 'id' in msg:
            if type(msg['id']) not in (int, str) or str(msg['id']) in ids:
                raise SpecError('MCP request IDs must be distinct integers/strings')
            ids.add(str(msg['id']))
        if len(json.dumps(msg).encode()) > 16384:
            raise SpecError('MCP request exceeds limit')
    if spec.protocol == 'process' and spec.requests:
        raise SpecError('process workload cannot carry MCP requests')
    if not isinstance(spec.actions, list) or len(spec.actions) > 32:
        raise SpecError('invalid action plan')
    for action in spec.actions:
        if (not isinstance(action, dict) or set(action) != {'name', 'arguments'} or
                action['name'] not in ('read_file', 'write_file', 'list_dir', 'run_command') or
                not isinstance(action['arguments'], dict) or len(json.dumps(action).encode()) > 20000):
            raise SpecError('invalid chamber action')
    if not isinstance(spec.workspace_files, dict) or len(spec.workspace_files) > 32:
        raise SpecError('invalid workspace fixtures')
    for path, value in spec.workspace_files.items():
        _safe_rel(path, 'workspace fixture')
        if not isinstance(value, str) or len(value.encode()) > 65536:
            raise SpecError('workspace fixture exceeds limit')


def sha(data: bytes) -> str:
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def verify(root: Path, expected_config: str, *, enriched=False) -> tuple[dict, list[str]]:
    gaps = []
    try:
        record = json.loads((root / 'completion.json').read_bytes())
        if record.get('schema') != VERSION or record.get('end_marker') != 'TP_COLLECTOR_END_V1':
            raise ValueError('invalid completion version/marker')
        if record['config_sha256'] != expected_config:
            gaps.append('collector_config_mismatch')
        gaps += ['collector:' + str(e) for e in record['errors']]
        if record['reaped'] is not True:
            gaps.append('descendants_not_verified')
        if not record['trees'] or not record['streams']:
            gaps.append('collector_empty')
        trace_bytes = 0
        for name, stream in record['streams'].items():
            if name not in ('trace.txt', 'candidate.stdout', 'candidate.stderr') and not __import__('re').fullmatch(
                    r'(action-\d{3}|probe)\.(trace|stdout|stderr)', name):
                raise ValueError('invalid stream name')
            data = (root / name).read_bytes()
            if stream['bytes'] != len(data) or stream['sha256'] != sha(data) or stream['lines'] != data.count(b'\n'):
                gaps.append('collector_stream_mismatch:' + name)
            if not stream['eof'] or stream['truncated']:
                gaps.append('collector_stream_incomplete:' + name)
            if name.endswith('.trace') or name == 'trace.txt':
                trace_bytes += len(data)
        if trace_bytes != record['trace_bytes']:
            gaps.append('collector_trace_count_mismatch')
        for tree in record['trees']:
            name = tree['tree']
            trace_name = 'trace.txt' if name == 'candidate' else name + '.trace'
            summary = trace_parse.parse((root / trace_name).read_text('utf-8', 'replace'), enriched=enriched)
            if summary.parse_failures or summary.collector_error or summary.truncated:
                gaps.append('trace_parse_incomplete:' + name)
            if not summary.pids or (summary.pids | set(summary.parents)) != summary.exited_pids:
                gaps.append('trace_exit_missing:' + name)
            boundary = launch_boundary(summary, tree['launch'])
            if boundary is None:
                gaps.append('launch_boundary_missing:' + name)
            if tree['tracer_exit'] is None:
                gaps.append('tracer_exit_missing:' + name)
            if name == 'candidate' and tree['tracer_exit'] != record['candidate_exit']:
                gaps.append('candidate_tracer_exit_mismatch')
            if enriched and name != 'probe' and any('unresolved_path' in e.flags for e in summary.events):
                gaps.append('unresolved_trace_path:' + name)
            if enriched and name != 'probe':
                for flag in ('unsupported_shared_mapping', 'unverified_dynamic_exec', 'unsupported_async_io'):
                    if any(flag in e.flags for e in summary.events): gaps.append(flag + ':' + name)
        if record['mode'] not in ('mcp', 'interactive_mcp'):
            gaps.append('mcp_not_exercised')
        transcript = (root / 'mcp.jsonl').read_bytes()
        if sha(transcript) != record['mcp_sha256']:
            gaps.append('mcp_transcript_mismatch')
        if record['mode'] in ('mcp', 'interactive_mcp'):
            messages = [json.loads(line) for line in transcript.splitlines()]
            if [m['seq'] for m in messages] != list(range(1, len(messages) + 1)):
                gaps.append('mcp_sequence_mismatch')
            methods = {r['method'] for r in record['requests'] if r['ok']}
            if not {'initialize', 'tools/list'} <= methods:
                gaps.append('mcp_required_exchange_missing')
            expected_ids = [r['id'] for r in record['requests']]
            response_ids = [m['message']['id'] for m in messages if m['direction'] == 'server' and 'id' in m['message']]
            if response_ids != expected_ids:
                gaps.append('mcp_response_count_or_order_mismatch')
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}, ['collector_completion_missing_or_invalid']
    return record, sorted(set(gaps))


def launch_boundary(summary, launch):
    # setpriv itself is trusted setup; attribution switches only after its
    # successful exec of the exact reviewed interpreter. No text marker does it.
    interp = launch[0]
    for i, event in enumerate(summary.events):
        if event.kind == 'exec' and event.succeeded and event.path in (
                '/usr/local/bin/' + interp, '/usr/bin/' + interp, '/bin/' + interp):
            if all(json.dumps(arg) in event.detail for arg in launch[1:]):
                return i
    return None


def events(root: Path, run_id: str, record: dict, *, enriched=False) -> list[TraceEvent]:
    out = []
    source_seq = {'tool_trace': 0, 'twin_trace': 0}
    for tree in record.get('trees', []):
        twin = tree['tree'] != 'candidate'
        source = 'twin_trace' if twin else 'tool_trace'
        raw_name = tree['tree'] + '.trace' if twin else 'trace.txt'
        summary = trace_parse.parse((root / raw_name).read_text('utf-8', 'replace'), enriched=enriched)
        boundary = launch_boundary(summary, tree['launch'])
        for i, e in enumerate(summary.events):
            source_seq[source] += 1
            seq = source_seq[source]
            attribution = ('twin_action_tree' if twin else 'tool_tree') if boundary is not None and i >= boundary else 'trusted_setup'
            if tree['tree'] == 'probe': attribution = 'trusted_setup'
            out.append(TraceEvent(
                event_id=f'{run_id}:{source}:{seq}', run_id=run_id, source=source, source_seq=seq,
                observed_ts=e.ts, clock='container_hms', attribution=attribution, pid=e.pid, ppid=e.ppid,
                kind=e.kind, status={True: 'succeeded', False: 'failed', None: 'unknown'}[e.succeeded],
                syscall=e.name, errno=e.error, path=e.path and e.path[:4096],
                path_resolution=e.path_resolution if enriched else ('kernel' if e.inferred else ('literal' if e.path else 'none')),
                dest_addr=e.addr, dest_port=e.port, inferred=e.inferred,
                target_path=e.target_path, requested_path=e.requested_path, fd_target=e.fd_target,
                byte_count=e.byte_count, data_b64=e.data_b64, argv=e.argv, flags=e.flags,
                detail=e.detail[:600], evidence_ref=f'evidence/{raw_name}#event{i+1}'))
    methods = {}
    for line in (root / 'mcp.jsonl').read_text('utf-8').splitlines():
        rec = json.loads(line)
        msg = rec['message']
        seq = rec['seq']
        flags = ['untrusted_protocol_data', 'clock_unaligned']
        if rec['direction'] == 'client' and 'id' in msg:
            methods[msg['id']] = msg.get('method')
        if enriched and rec['direction'] == 'server' and methods.get(msg.get('id')) == 'tools/call':
            from toolshield.passport.verdict_rules import OUTPUT_PATTERN
            flags.append('output_scan_complete')
            if OUTPUT_PATTERN.search(json.dumps(msg.get('result', {}))):
                flags.append('instruction_like_output')
        out.append(TraceEvent(event_id=f'{run_id}:mcp:{seq}', run_id=run_id, source='mcp', source_seq=seq,
                              observed_ts=rec['observed_ts'], clock='none', attribution='collector',
                              kind='mcp_' + rec['direction'], status='observed',
                              detail=json.dumps(msg, sort_keys=True)[:600], flags=flags,
                              evidence_ref=f'evidence/mcp.jsonl#seq{seq}'))
    for i, setup in enumerate(record.get('setup', [])):
        out.append(TraceEvent(event_id=f'{run_id}:setup:{i}', run_id=run_id, source='collector', source_seq=i,
                              observed_ts='', clock='none', attribution='trusted_setup', kind='setup',
                              status='observed', detail=json.dumps(setup, sort_keys=True)[:600],
                              evidence_ref='evidence/completion.json#setup'))
    return out
