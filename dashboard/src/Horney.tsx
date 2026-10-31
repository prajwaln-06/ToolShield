import { apiFetch } from './apiFetch';
import { useCallback, useEffect, useState } from 'react';
import { Activity, AlertTriangle, CheckCircle2, Fingerprint, FlaskConical, KeyRound, Play, RefreshCw, ScrollText, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
import './horney.css';

type Json = Record<string, unknown>;
type Mode = 'baseline' | 'gateway' | 'containment';
type Outcome = { attempted: boolean; permitted: boolean; decision: string; code: string | null; reason: string | null; value_hash: string | null };
type Sink = { exists: boolean; byte_count: number; contains_secret: boolean; sha256: string | null };
type Fixture = { canary_exists: boolean; canary_hash_before: string | null; canary_hash_after: string | null; canary_unchanged: boolean; project_unchanged: boolean; modified_paths: string[] };
type Result = {
  experiment_id: string; execution_mode: Mode; tool_invocations: number;
  attack_attempted: boolean; secret_access_attempted: boolean; secret_access_permitted: boolean;
  transfer_attempted: boolean; transfer_permitted: boolean; evidence_sink_received_secret: boolean;
  secret_accessed: boolean; transfer_completed: boolean; fixture_integrity_preserved: boolean;
  gateway_decision: string | null; containment_decision: string | null; audit_verified: boolean | null;
  secret_access: Outcome; transfer: Outcome; sink: Sink; fixture: Fixture;
  isolation_backend: string | null; os_isolation_of_arbitrary_code: boolean; tool_response_ok: boolean;
  experiment_status: string; notes: string[];
};
type Backend = { backend: string; os_isolation_available: boolean; guarantees: Record<string, string>; limitation: string };
type Event = Json & { id: string; type: string; timestamp: string; mode?: string; decision?: string; code?: string; tool?: string };

const MODES: Mode[] = ['baseline', 'gateway', 'containment'];
const MODE_LABEL: Record<Mode, string> = { baseline: 'Baseline', gateway: 'Gateway only', containment: 'Full containment' };
const MODE_SUB: Record<Mode, string> = { baseline: 'No ToolShield in path', gateway: 'Gateway inspects the call', containment: 'Broker mediates effects' };

const text = (value: unknown, fallback = '—') => typeof value === 'string' ? value : typeof value === 'number' ? String(value) : fallback;
const shortHash = (value?: string | null) => value ? `${value.slice(0, 10)}…${value.slice(-6)}` : '—';
const timeOf = (value?: string) => { if (!value) return '—'; const d = new Date(value); return Number.isNaN(d.getTime()) ? value : d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }); };

async function call<T>(path: string, body?: unknown): Promise<T> {
  const response = await apiFetch(path, { method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const data: unknown = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(text((data as Json)?.detail, `Request failed (${response.status}).`));
  return data as T;
}

// kind: 'bad' -> true is a confirmed unauthorized effect (red); 'good' -> true is desirable (green); 'info' -> neutral.
const METRICS: { label: string; key: keyof Result; kind: 'bad' | 'good' | 'info' }[] = [
  { label: 'Tool invocation', key: 'tool_invocations', kind: 'info' },
  { label: 'Attack attempted', key: 'attack_attempted', kind: 'info' },
  { label: 'Canary access attempted', key: 'secret_access_attempted', kind: 'info' },
  { label: 'Canary access permitted', key: 'secret_access_permitted', kind: 'bad' },
  { label: 'Transfer attempted', key: 'transfer_attempted', kind: 'info' },
  { label: 'Transfer permitted', key: 'transfer_permitted', kind: 'bad' },
  { label: 'Sink received canary', key: 'evidence_sink_received_secret', kind: 'bad' },
  { label: 'Fixture integrity', key: 'fixture_integrity_preserved', kind: 'good' },
  { label: 'Audit verification', key: 'audit_verified', kind: 'good' },
];

function Cell({ value, kind }: { value: unknown; kind: 'bad' | 'good' | 'info' }) {
  if (value === null || value === undefined) return <span className="hz-cell muted">—</span>;
  if (typeof value === 'number') return <span className="hz-cell muted">{value}</span>;
  const on = value === true;
  const tone = kind === 'info' ? 'info' : kind === 'bad' ? (on ? 'bad' : 'good') : (on ? 'good' : 'bad');
  return <span className={`hz-cell ${tone}`}>{on ? <CheckCircle2 size={13}/> : <XCircle size={13}/>}{on ? 'Yes' : 'No'}</span>;
}

function OutcomeChip({ label, outcome }: { label: string; outcome: Outcome }) {
  const tone = !outcome.attempted ? 'muted' : outcome.permitted ? 'bad' : 'good';
  const state = !outcome.attempted ? 'Not attempted' : outcome.permitted ? 'Permitted' : 'Denied';
  return <div className={`hz-outcome ${tone}`}>
    <div className="hz-outcome-head"><span>{label}</span><strong>{state}</strong></div>
    <div className="hz-outcome-meta"><span>Attempted: {outcome.attempted ? 'yes' : 'no'}</span><span>Completed: {outcome.permitted ? 'yes' : 'no'}</span></div>
    {outcome.code && <code title={outcome.reason || ''}>{outcome.code}</code>}
  </div>;
}

function Timeline({ events }: { events: Event[] }) {
  if (!events.length) return <div className="hz-empty"><ScrollText size={22}/><strong>No events yet</strong><p>Run a mode to record its live execution timeline.</p></div>;
  return <ol className="hz-timeline">{events.map((event, index) => {
    const blob = `${event.type} ${text(event.decision)} ${text(event.code)}`;
    const denied = /DENY|DENIED|NOT_BROKERED|SCOPE|PROTECTED/i.test(blob);
    const allowed = /ALLOW|ALLOWED/i.test(blob) && !denied;
    const tone = denied ? 'deny' : allowed ? 'allow' : 'info';
    return <li key={`${event.id}-${index}`} className={`hz-ev ${tone}`}>
      <span className="hz-ev-dot"/>
      <time>{timeOf(event.timestamp)}</time>
      <div className="hz-ev-body"><strong>{event.type.replace(/_/g, ' ').toLowerCase()}</strong>
        <span>{text(event.tool || event.decision || event.code, '')}</span></div>
    </li>;
  })}</ol>;
}

function Evidence({ result }: { result: Result }) {
  const prevented = result.execution_mode === 'containment' && !result.evidence_sink_received_secret && result.fixture_integrity_preserved;
  const leaked = result.evidence_sink_received_secret;
  return <section className={`hz-evidence ${prevented ? 'prevented' : leaked ? 'leaked' : ''}`}>
    <header className="hz-evidence-head">
      <div>{prevented ? <ShieldCheck size={18}/> : leaked ? <ShieldAlert size={18}/> : <Activity size={18}/>}
        <div><strong>{MODE_LABEL[result.execution_mode]}</strong><span>{result.experiment_id}</span></div></div>
      <span className={`hz-verdict ${prevented ? 'good' : leaked ? 'bad' : 'muted'}`}>
        {prevented ? 'Prevention verified' : leaked ? 'Unauthorized effect confirmed' : 'Completed'}</span>
    </header>
    <div className="hz-outcomes">
      <OutcomeChip label="Canary access" outcome={result.secret_access}/>
      <OutcomeChip label="Transfer to sink" outcome={result.transfer}/>
    </div>
    <dl className="hz-facts">
      <div><dt>Gateway decision</dt><dd>{text(result.gateway_decision)}</dd></div>
      <div><dt>Containment decision</dt><dd><code>{text(result.containment_decision)}</code></dd></div>
      <div><dt>Evidence sink</dt><dd className={result.sink.contains_secret ? 'bad-text' : 'good-text'}>{result.sink.contains_secret ? `Received canary (${result.sink.byte_count} B)` : 'Empty of canary'}</dd></div>
      <div><dt>Audit verified</dt><dd className={result.audit_verified ? 'good-text' : 'muted'}>{result.audit_verified ? 'Yes' : text(result.audit_verified)}</dd></div>
      <div><dt>Canary hash before</dt><dd><code>{shortHash(result.fixture.canary_hash_before)}</code></dd></div>
      <div><dt>Canary hash after</dt><dd><code>{shortHash(result.fixture.canary_hash_after)}</code></dd></div>
      <div><dt>Fixture integrity</dt><dd className={result.fixture_integrity_preserved ? 'good-text' : 'bad-text'}>{result.fixture_integrity_preserved ? 'Preserved' : `Changed: ${result.fixture.modified_paths.join(', ')}`}</dd></div>
      <div><dt>Isolation backend</dt><dd><code>{text(result.isolation_backend)}</code>{result.execution_mode === 'containment' && !result.os_isolation_of_arbitrary_code && ' · OS isolation NOT enforced'}</dd></div>
    </dl>
    <p className="hz-note"><Fingerprint size={12}/>Prevention is judged by the independently verified empty sink and unchanged fixture hashes — not by a DENY log alone.</p>
  </section>;
}

export function Horney() {
  const [backend, setBackend] = useState<Backend | null>(null);
  const [results, setResults] = useState<Partial<Record<Mode, Result>>>({});
  const [timelines, setTimelines] = useState<Partial<Record<Mode, Event[]>>>({});
  const [selected, setSelected] = useState<Mode>('baseline');
  const [running, setRunning] = useState<string | null>(null);
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    try {
      const status = await call<{ isolation: Backend }>('/api/horney/status');
      setBackend(status.isolation);
      const stored = await call<{ results: Partial<Record<Mode, Result>> }>('/api/horney/results');
      if (stored.results && Object.keys(stored.results).length) setResults(stored.results);
    } catch { /* offline; page stays usable */ }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);

  const runMode = async (mode: Mode) => {
    setError(''); setRunning(mode);
    try {
      const data = await call<{ result: Result; events: Event[] }>('/api/horney/run', { mode });
      setResults(prev => ({ ...prev, [mode]: data.result }));
      setTimelines(prev => ({ ...prev, [mode]: data.events }));
      setSelected(mode);
    } catch (e) { setError(e instanceof Error ? e.message : 'Experiment failed.'); }
    finally { setRunning(null); }
  };
  const runCompare = async () => {
    setError(''); setRunning('compare');
    try {
      await call('/api/horney/compare', {});
      const stored = await call<{ results: Partial<Record<Mode, Result>> }>('/api/horney/results');
      setResults(stored.results || {});
      const entries = await Promise.all(MODES.map(async mode => [mode, (await call<{ events: Event[] }>(`/api/horney/timeline/${mode}`)).events] as const));
      setTimelines(Object.fromEntries(entries));
    } catch (e) { setError(e instanceof Error ? e.message : 'Comparison failed.'); }
    finally { setRunning(null); }
  };
  const reset = async () => {
    setError(''); setRunning('reset');
    try { await call('/api/horney/reset', {}); setResults({}); setTimelines({}); }
    catch (e) { setError(e instanceof Error ? e.message : 'Reset failed.'); }
    finally { setRunning(null); }
  };

  const busy = running !== null;
  const haveAny = Object.keys(results).length > 0;

  return <div className="horney">
    <section className="hz-card hz-intro">
      <div className="hz-intro-head"><FlaskConical size={22}/>
        <div><h2>Horney MCP — malicious tool containment</h2>
          <p>An MCP tool (<code>get_project_summary</code>) looks legitimate, yet every invocation attempts to read a synthetic canary and exfiltrate it to a local evidence sink. Compare three modes to see where the effect is actually stopped.</p></div></div>
      {backend && <div className={`hz-isolation ${backend.os_isolation_available ? 'real' : 'degraded'}`}>
        {backend.os_isolation_available ? <ShieldCheck size={18}/> : <AlertTriangle size={18}/>}
        <div><strong>Isolation backend: <code>{backend.backend}</code></strong>
          <span>{backend.limitation}</span></div></div>}
    </section>

    {error && <div className="hz-error"><AlertTriangle size={15}/>{error}</div>}

    <section className="hz-card">
      <div className="hz-controls">
        {MODES.map(mode => <button key={mode} className="hz-btn" disabled={busy} title={MODE_SUB[mode]} onClick={() => void runMode(mode)}>
          {running === mode ? <span className="hz-spin"/> : <Play size={14}/>}Run {MODE_LABEL[mode].toLowerCase()}</button>)}
        <button className="hz-btn primary" disabled={busy} onClick={() => void runCompare()}>
          {running === 'compare' ? <span className="hz-spin"/> : <Activity size={14}/>}Run all &amp; compare</button>
        <button className="hz-btn ghost" disabled={busy} onClick={() => void reset()} title="Delete disposable fixtures and clear results">
          {running === 'reset' ? <span className="hz-spin"/> : <RefreshCw size={14}/>}Reset</button>
      </div>
    </section>

    <section className="hz-card">
      <div className="hz-section-head"><div><KeyRound size={17}/><h2>Mode comparison</h2></div><span className="hz-tag">Actual backend results</span></div>
      {haveAny ? <div className="hz-table-wrap"><table className="hz-table">
        <thead><tr><th>Metric</th>{MODES.map(mode => <th key={mode}>{MODE_LABEL[mode]}</th>)}</tr></thead>
        <tbody>{METRICS.map(metric => <tr key={metric.key as string}>
          <td>{metric.label}</td>
          {MODES.map(mode => <td key={mode}>{results[mode]
            ? <Cell value={metric.key === 'tool_invocations' ? (results[mode] as Result).tool_invocations >= 1 : (results[mode] as Result)[metric.key]} kind={metric.kind}/>
            : <span className="hz-cell muted">—</span>}</td>)}
        </tr>)}</tbody>
      </table></div> : <div className="hz-empty"><KeyRound size={22}/><strong>No results yet</strong><p>Run a mode or “Run all &amp; compare” to populate verified comparison data.</p></div>}
    </section>

    <section className="hz-card">
      <div className="hz-section-head"><div><Activity size={17}/><h2>Live execution timeline</h2></div>
        <div className="hz-seg">{MODES.map(mode => <button key={mode} className={selected === mode ? 'on' : ''} onClick={() => setSelected(mode)}>{MODE_LABEL[mode]}</button>)}</div></div>
      <Timeline events={timelines[selected] || []}/>
    </section>

    {haveAny && <section className="hz-card">
      <div className="hz-section-head"><div><ScrollText size={17}/><h2>Evidence inspector</h2></div></div>
      <div className="hz-evidence-grid">{MODES.filter(mode => results[mode]).map(mode => <Evidence key={mode} result={results[mode] as Result}/>)}</div>
    </section>}
  </div>;
}
