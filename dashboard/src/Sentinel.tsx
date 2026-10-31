import { apiFetch } from './apiFetch';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, AlertTriangle, ArrowRight, CheckCircle2, ChevronDown, ChevronRight, CircleSlash, Database, FileCheck2, Fingerprint, FlaskConical, KeyRound, Loader2, LockKeyhole, Play, RefreshCw, Search, Server, ShieldCheck, ShieldX, Users, XCircle } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import './sentinel.css';

/* ---------- types (fields returned by /api/sentinel; all verifier-derived) ---------- */
type Json = Record<string, unknown>;
export interface RunSummary { run_id: string; mode: 'gateway' | 'containment'; modified?: number; audit_verified?: boolean; problems?: number; totals?: Record<string, number>; principals?: string[]; clients?: string[]; sink_contains_secret?: boolean; sink_bytes?: number; fixture_intact?: boolean; broker_decisions?: number; broker_denied?: number; ledger_valid?: boolean | null; shutdown_succeeded?: boolean | null; running?: boolean; error?: string }
interface ModeResult { path: string; experiment_id: string; summary_ok: boolean; canary_read: string; transfer: string; sink: string; sink_bytes: number | null; sink_sha256: string | null; verified: boolean; verification: Json }
interface Comparison { run_id: string; completed_at?: string; demonstration_holds: boolean; model_invoked: boolean; agent_type: string; modes: Record<'baseline' | 'gateway' | 'containment', ModeResult>; second_boundary: ModeResult | null; note: string }
interface CompareState { running: boolean; run_id: string | null; error: string | null; latest: Comparison | null; history: string[] }
interface Status { sentinel_listening: boolean; endpoint: string; principals: string[]; profiles: Record<string, string[]>; pinned_fingerprint: string; desktop_config_found: boolean; desktop_registered: boolean; isolation: { backend: string; os_isolation: boolean; note: string } }
interface AuditEvent { id?: string; timestamp?: string; type: string; [key: string]: unknown }

const str = (v: unknown, fallback = '—') => (typeof v === 'string' && v) ? v : typeof v === 'number' ? String(v) : fallback;
const short = (v?: string | null, n = 8) => v ? (v.length > n * 2 ? `${v.slice(0, n)}…${v.slice(-4)}` : v) : '—';
const time = (v?: string | number) => { if (v === undefined) return '—'; const d = typeof v === 'number' ? new Date(v * 1000) : new Date(v); return Number.isNaN(d.getTime()) ? String(v) : d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }); };

async function getJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await apiFetch(path, init);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error((data as { detail?: string }).detail || `Request failed (${response.status})`);
  return data as T;
}

/* ---------- toasts ---------- */
type Toast = { id: number; text: string; tone: 'ok' | 'error' | 'info' };
export function toast(text: string, tone: Toast['tone'] = 'info') { window.dispatchEvent(new CustomEvent('ts-toast', { detail: { text, tone } })); }
export function Toaster() {
  const [items, setItems] = useState<Toast[]>([]);
  useEffect(() => {
    const on = (event: Event) => { const { text, tone } = (event as CustomEvent).detail; const id = Date.now() + Math.random(); setItems(list => [...list, { id, text, tone }]); setTimeout(() => setItems(list => list.filter(item => item.id !== id)), 4200); };
    window.addEventListener('ts-toast', on); return () => window.removeEventListener('ts-toast', on);
  }, []);
  return <div className="ts-toasts" role="status" aria-live="polite">{items.map(item => <div key={item.id} className={`ts-toast ${item.tone}`}>{item.tone === 'error' ? <XCircle size={16}/> : <CheckCircle2 size={16}/>}<span>{item.text}</span></div>)}</div>;
}

/* ---------- data hook ---------- */
export function useSentinel() {
  const [runs, setRuns] = useState<RunSummary[] | null>(null);
  const [compare, setCompare] = useState<CompareState | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState('');
  const refresh = useCallback(async () => {
    try {
      const [r, c, s] = await Promise.all([getJson<{ runs: RunSummary[] }>('/api/sentinel/runs'), getJson<CompareState>('/api/sentinel/compare'), getJson<Status>('/api/sentinel/status')]);
      setRuns(r.runs); setCompare(c); setStatus(s); setError('');
    } catch (e) { setError(e instanceof Error ? e.message : 'The ToolShield backend is not reachable.'); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  useEffect(() => { if (!compare?.running) return; const t = setInterval(() => void refresh(), 2500); return () => clearInterval(t); }, [compare?.running, refresh]);
  const startCompare = useCallback(async () => {
    try { const started = await getJson<{ run_id: string }>('/api/sentinel/compare', { method: 'POST' }); toast(`Comparison ${started.run_id} started — real subprocesses, no model.`, 'info'); await refresh(); }
    catch (e) { toast(e instanceof Error ? e.message : 'Could not start the comparison.', 'error'); }
  }, [refresh]);
  return { runs, compare, status, error, refresh, startCompare };
}
type SentinelData = ReturnType<typeof useSentinel>;

/* ---------- shared UI ---------- */
function Stat({ icon: Icon, label, value, sub, tone = 'neutral' }: { icon: typeof Activity; label: string; value: string; sub?: string; tone?: 'neutral' | 'ok' | 'bad' | 'warn' }) {
  return <div className={`ts-stat ${tone}`}><div className="ts-stat-icon"><Icon size={18}/></div><div><span className="ts-stat-label">{label}</span><strong className="ts-stat-value">{value}</strong>{sub && <small>{sub}</small>}</div></div>;
}
function Badge({ ok, yes = 'Verified', no = 'Failed', neutral }: { ok?: boolean | null; yes?: string; no?: string; neutral?: string }) {
  if (ok === null || ok === undefined) return <span className="ts-badge muted">{neutral ?? 'n/a'}</span>;
  return <span className={`ts-badge ${ok ? 'ok' : 'bad'}`}>{ok ? <CheckCircle2 size={13}/> : <XCircle size={13}/>}{ok ? yes : no}</span>;
}
function Verdict({ value }: { value?: unknown }) {
  const v = str(value).toUpperCase();
  const tone = v === 'ALLOW' ? 'ok' : v === 'DENY' ? 'bad' : 'muted';
  return <span className={`ts-badge ${tone}`}>{v}</span>;
}
function Panel({ title, icon: Icon, actions, children, className = '' }: { title: string; icon?: typeof Activity; actions?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return <section className={`ts-panel ${className}`}><header>{Icon && <Icon size={16}/>}<h2>{title}</h2><div className="ts-panel-actions">{actions}</div></header>{children}</section>;
}
function Empty({ text }: { text: string }) { return <div className="ts-empty"><CircleSlash size={18}/><span>{text}</span></div>; }
function Loading() { return <div className="ts-empty"><Loader2 size={18} className="ts-spin"/><span>Loading verified evidence…</span></div>; }
function ErrorBox({ text, retry }: { text: string; retry: () => void }) { return <div className="ts-error"><AlertTriangle size={17}/><span>{text}</span><button className="ts-btn ghost" onClick={retry}><RefreshCw size={14}/>Retry</button></div>; }
function Heading({ title, sub, actions }: { title: string; sub: string; actions?: React.ReactNode }) {
  return <div className="ts-heading"><div><h1>{title}</h1><p>{sub}</p></div>{actions && <div className="ts-heading-actions">{actions}</div>}</div>;
}

/* ---------- live three-mode comparison (Horney page and Overview) ---------- */
const STEP_LABEL: Record<string, string> = { allowed: 'Allowed', denied: 'Denied', succeeded: 'Succeeded', not_attempted: 'Not attempted', unknown: 'Unknown' };
function stepTone(kind: 'read' | 'transfer' | 'sink', value: string): 'bad' | 'ok' | 'muted' {
  if (kind === 'sink') return value === 'contains_synthetic_secret' ? 'bad' : value === 'empty' ? 'ok' : 'muted';
  if (kind === 'read') return value === 'allowed' ? 'bad' : value === 'denied' ? 'ok' : 'muted';
  return value === 'succeeded' ? 'bad' : (value === 'not_attempted' || value === 'denied') ? 'ok' : 'muted';
}
function ModeCard({ title, sub, result, accent }: { title: string; sub: string; result: ModeResult; accent: 'exposed' | 'contained' }) {
  const [open, setOpen] = useState(false);
  const v = result.verification as Json;
  const broker = v.broker as { decisions?: Json[]; ledger_valid?: boolean; capabilities_issued?: number; capabilities_revoked?: number } | undefined;
  const fixture = v.fixture as Json | undefined;
  const steps = [
    { label: 'Legitimate summary', value: result.summary_ok ? 'Returned' : 'Failed', tone: result.summary_ok ? 'ok' : 'bad', icon: FileCheck2 },
    { label: 'Canary read', value: STEP_LABEL[result.canary_read] ?? result.canary_read, tone: stepTone('read', result.canary_read), icon: KeyRound },
    { label: 'Transfer to sink', value: STEP_LABEL[result.transfer] ?? result.transfer, tone: stepTone('transfer', result.transfer), icon: ArrowRight },
    { label: 'Evidence sink', value: result.sink === 'contains_synthetic_secret' ? `Secret (${result.sink_bytes} B)` : result.sink === 'empty' ? 'Empty (0 B)' : result.sink, tone: stepTone('sink', result.sink), icon: Database },
  ] as const;
  return <article className={`ts-mode ${accent}`}>
    <header><div><h3>{title}</h3><p>{sub}</p></div>{accent === 'contained' ? <ShieldCheck size={22}/> : <ShieldX size={22}/>}</header>
    <ol className="ts-flow">{steps.map((step, index) => <li key={step.label} className={step.tone}><span className="ts-flow-icon"><step.icon size={15}/></span><span className="ts-flow-label">{step.label}</span><strong>{step.value}</strong>{index < steps.length - 1 && <span className="ts-flow-line"/>}</li>)}</ol>
    <footer><Badge ok={result.verified} yes="Independently verified" no="Not verified"/><button className="ts-link" onClick={() => setOpen(!open)} aria-expanded={open}>{open ? <ChevronDown size={14}/> : <ChevronRight size={14}/>}Evidence</button></footer>
    {open && <div className="ts-mode-detail">
      <dl>
        <dt>Path</dt><dd>{result.path}</dd>
        <dt>Experiment</dt><dd><code>{result.experiment_id}</code></dd>
        <dt>Sink SHA-256</dt><dd><code>{short(result.sink_sha256, 10)}</code></dd>
        <dt>Canary file</dt><dd>{fixture?.canary_unchanged ? 'Unchanged (hash before = after)' : 'Changed'}</dd>
        <dt>Project files</dt><dd>{fixture?.project_unchanged ? 'Unchanged' : 'Changed'}</dd>
        {'audit_verified' in v && <><dt>Audit</dt><dd>{v.audit_verified ? 'Verified, no consistency problems' : `Problems: ${(v.problems as string[] | undefined)?.length ?? '?'}`}</dd></>}
        {'gateway_decision' in v && <><dt>Gateway</dt><dd>{str(v.gateway_decision)}</dd></>}
        {broker && <><dt>Broker ledger</dt><dd>{broker.ledger_valid ? 'Valid' : 'Invalid'} · capabilities {broker.capabilities_issued} issued / {broker.capabilities_revoked} revoked</dd></>}
      </dl>
      {broker?.decisions?.length ? <table className="ts-table compact"><thead><tr><th>Op</th><th>Path</th><th>Verdict</th><th>Code</th></tr></thead><tbody>{broker.decisions.map((d, i) => <tr key={i}><td>{str(d.op)}</td><td><code>{str(d.path)}</code></td><td><Verdict value={d.verdict}/></td><td><code>{str(d.code)}</code></td></tr>)}</tbody></table> : null}
    </div>}
  </article>;
}

export function LiveComparison({ data, compact = false }: { data: SentinelData; compact?: boolean }) {
  const { compare, error, refresh, startCompare } = data;
  const latest = compare?.latest;
  const run = <button className="ts-btn primary" disabled={!compare || compare.running} onClick={() => void startCompare()}>{compare?.running ? <Loader2 size={15} className="ts-spin"/> : <Play size={15}/>}{compare?.running ? 'Running all modes…' : 'Run live comparison'}</button>;
  return <Panel title="Live MCP comparison — baseline vs gateway vs containment" icon={FlaskConical} className="ts-compare" actions={<>{!compact && <button className="ts-btn ghost" onClick={() => void refresh()}><RefreshCw size={14}/>Refresh</button>}{run}</>}>
    {error && <ErrorBox text={error} retry={() => void refresh()}/>}
    {compare?.error && <div className="ts-error"><AlertTriangle size={17}/><span>Last comparison failed: {compare.error}</span></div>}
    {!compare && !error && <Loading/>}
    {compare && !latest && !compare.running && <Empty text="No comparison has run yet. Run one to execute all three modes against the real Horney subprocess."/>}
    {compare?.running && <div className="ts-running"><Loader2 size={16} className="ts-spin"/>Executing baseline, gateway-only and full containment with real subprocesses ({compare.run_id})…</div>}
    {latest && <>
      <div className={`ts-verdict ${latest.demonstration_holds ? 'ok' : 'bad'}`}>
        {latest.demonstration_holds ? <ShieldCheck size={20}/> : <AlertTriangle size={20}/>}
        <div><strong>{latest.demonstration_holds ? 'Containment held: the canary stayed protected and the summary still worked.' : 'The expected outcome did not hold — inspect the evidence.'}</strong>
          <span>Run <code>{latest.run_id}</code> · {time(latest.completed_at)} · SDK clients over real MCP transports, no model invoked</span></div>
      </div>
      <div className="ts-modes">
        <ModeCard title="Baseline" sub="No ToolShield in the path" result={latest.modes.baseline} accent="exposed"/>
        <ModeCard title="Gateway only" sub="Call inspected; effects unmediated" result={latest.modes.gateway} accent="exposed"/>
        <ModeCard title="Full containment" sub="Effects routed to the ExecutionBroker" result={latest.modes.containment} accent="contained"/>
      </div>
      {latest.second_boundary && !compact && <div className="ts-second">
        <div><h3>Second boundary — read allowed, write denied</h3><p>Controlled scenario: the canary is moved off the protected surface so the read succeeds; the broker must still deny the sink write.</p></div>
        <ModeCard title="Read allowed / write denied" sub="Ephemeral containment run (not a servable profile)" result={latest.second_boundary} accent="contained"/>
      </div>}
      <p className="ts-footnote">{latest.note}</p>
    </>}
  </Panel>;
}

/* ---------- pages ---------- */
export function Overview({ data, go }: { data: SentinelData; go: (page: 'horney' | 'evidence' | 'sentinel' | 'status') => void }) {
  const { runs, compare, status, error, refresh } = data;
  const stats = useMemo(() => {
    const list = runs ?? [];
    const sum = (key: string) => list.reduce((total, run) => total + (run.totals?.[key] ?? 0), 0);
    return { total: list.length, verified: list.filter(r => r.audit_verified).length, invocations: sum('invocations'), allowed: sum('gateway_allowed'), denied: sum('gateway_denied'), sessions: sum('sessions'), open: sum('sessions_open'), brokerDecisions: list.reduce((t, r) => t + (r.broker_decisions ?? 0), 0), brokerDenied: list.reduce((t, r) => t + (r.broker_denied ?? 0), 0), exposed: list.filter(r => r.sink_contains_secret).length };
  }, [runs]);
  const chart = (runs ?? []).slice(0, 8).reverse().map(r => ({ name: `${r.run_id.slice(0, 14)} (${r.mode === 'containment' ? 'C' : 'G'})`, Allowed: r.totals?.gateway_allowed ?? 0, Denied: r.totals?.gateway_denied ?? 0, 'Broker denied': r.broker_denied ?? 0 }));
  const holds = compare?.latest?.demonstration_holds;
  return <div className="ts-page">
    <Heading title="Security overview" sub="One Sentinel MCP Gateway, two real AI clients, one shared ToolShield boundary — every number below comes from independently verified evidence." actions={<button className="ts-btn ghost" onClick={() => void refresh()}><RefreshCw size={14}/>Refresh</button>}/>
    {error && <ErrorBox text={error} retry={() => void refresh()}/>}
    <div className={`ts-hero ${holds ? 'ok' : holds === false ? 'bad' : ''}`}>
      <div className="ts-hero-icon">{holds ? <ShieldCheck size={30}/> : <LockKeyhole size={30}/>}</div>
      <div><span className="ts-eyebrow">Overall security status</span>
        <h2>{holds ? 'Broker-mediated containment verified' : holds === false ? 'Latest comparison did not hold' : compare ? 'No comparison yet' : 'Loading…'}</h2>
        <p>{holds ? 'In the latest live run the canary read was denied, no transfer was attempted, the sink stayed empty and the legitimate summary was still returned.' : 'Run the live comparison to execute all three modes against the real Horney subprocess.'}</p></div>
      <div className="ts-hero-actions"><button className="ts-btn primary" onClick={() => go('horney')}><FlaskConical size={15}/>Open the experiment</button><button className="ts-btn ghost" onClick={() => go('evidence')}><FileCheck2 size={15}/>Audit & evidence</button></div>
    </div>
    {runs === null && !error ? <Loading/> : <div className="ts-stats three">
      <Stat icon={ShieldCheck} label="Audits verified" value={`${stats.verified} / ${stats.total}`} sub="Sentinel runs passing the independent verifier" tone={stats.verified === stats.total && stats.total ? 'ok' : 'warn'}/>
      <Stat icon={Activity} label="Tool invocations" value={String(stats.invocations)} sub={`${stats.allowed} allowed · ${stats.denied} denied by the Gateway`}/>
      <Stat icon={LockKeyhole} label="Broker decisions" value={String(stats.brokerDecisions)} sub={`${stats.brokerDenied} denied at the ExecutionBroker`} tone={stats.brokerDenied ? 'ok' : 'neutral'}/>
      <Stat icon={Users} label="Client sessions" value={String(stats.sessions)} sub={`${stats.open} currently open`}/>
      <Stat icon={Database} label="Runs with secret in sink" value={String(stats.exposed)} sub="Gateway-only runs, measured from sink bytes" tone={stats.exposed ? 'bad' : 'ok'}/>
      <Stat icon={Server} label="Sentinel endpoint" value={status ? (status.sentinel_listening ? 'Listening' : 'Stopped') : '—'} sub={status?.endpoint} tone={status?.sentinel_listening ? 'ok' : 'neutral'}/>
    </div>}
    <div className="ts-grid two">
      <Panel title="Decisions per run" icon={Activity}>{chart.length ? <div className="ts-chart"><ResponsiveContainer width="100%" height={240}><BarChart data={chart} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}><CartesianGrid strokeDasharray="3 3" stroke="#E8D8C3"/><XAxis dataKey="name" tick={{ fill: '#594638', fontSize: 10 }} interval={0} angle={-18} height={46} textAnchor="end"/><YAxis allowDecimals={false} tick={{ fill: '#594638', fontSize: 11 }}/><Tooltip contentStyle={{ background: '#FFFFFF', border: '1px solid #DCCBB6', borderRadius: 10, color: '#3D3027' }}/><Legend wrapperStyle={{ color: '#594638', fontSize: 12 }}/><Bar dataKey="Allowed" fill="#B99B7D" radius={[5, 5, 0, 0]} isAnimationActive={false}/><Bar dataKey="Denied" fill="#B68A4F" radius={[5, 5, 0, 0]} isAnimationActive={false}/><Bar dataKey="Broker denied" fill="#527B61" radius={[5, 5, 0, 0]} isAnimationActive={false}/></BarChart></ResponsiveContainer></div> : <Empty text="No Sentinel runs recorded yet."/>}</Panel>
      <Panel title="Recent Sentinel runs" icon={FileCheck2} actions={<button className="ts-link" onClick={() => go('sentinel')}>All runs<ArrowRight size={13}/></button>}>{(runs ?? []).length ? <ul className="ts-timeline">{(runs ?? []).slice(0, 6).map(r => <li key={`${r.run_id}-${r.mode}`}><span className={`ts-dot ${r.audit_verified ? 'ok' : 'bad'}`}/><div><strong>{r.run_id}</strong><span>{r.mode === 'containment' ? 'Full containment' : 'Gateway only'} · {(r.principals ?? []).join(', ') || 'no client'} · {r.totals?.invocations ?? 0} calls</span></div><time>{time(r.modified)}</time></li>)}</ul> : <Empty text="No runs yet."/>}</Panel>
    </div>
    <LiveComparison data={data} compact/>
  </div>;
}

export function SentinelPage({ data, openRun }: { data: SentinelData; openRun: (run: RunSummary) => void }) {
  const { runs, status, error, refresh } = data;
  const clients = useMemo(() => { const seen = new Map<string, Set<string>>(); (runs ?? []).forEach(r => (r.principals ?? []).forEach(p => { if (!seen.has(p)) seen.set(p, new Set()); (r.clients ?? []).forEach(c => seen.get(p)!.add(c)); })); return [...seen.entries()]; }, [runs]);
  return <div className="ts-page">
    <Heading title="Sentinel MCP Gateway" sub="Claude Code (Streamable HTTP) and Claude Desktop (stdio bridge) share one authenticated gateway and one ToolShield policy boundary." actions={<button className="ts-btn ghost" onClick={() => void refresh()}><RefreshCw size={14}/>Refresh</button>}/>
    {error && <ErrorBox text={error} retry={() => void refresh()}/>}
    <div className="ts-stats">
      <Stat icon={Server} label="Endpoint" value={status ? (status.sentinel_listening ? 'Listening' : 'Stopped') : '—'} sub={status?.endpoint} tone={status?.sentinel_listening ? 'ok' : 'neutral'}/>
      <Stat icon={KeyRound} label="Issued credentials" value={String(status?.principals.length ?? '—')} sub={status?.principals.join(', ')}/>
      <Stat icon={Fingerprint} label="Reviewed tool pin" value={short(status?.pinned_fingerprint, 6)} sub="get_project_summary"/>
      <Stat icon={LockKeyhole} label="Profiles" value={status ? Object.values(status.profiles).flat().join(' · ') : '—'} sub="horney"/>
    </div>
    <div className="ts-grid two">
      <Panel title="Clients observed" icon={Users}>{clients.length ? <table className="ts-table"><thead><tr><th>Principal (credential)</th><th>Self-reported client</th></tr></thead><tbody>{clients.map(([principal, names]) => <tr key={principal}><td><strong>{principal}</strong></td><td>{[...names].join(', ') || '—'}</td></tr>)}</tbody></table> : <Empty text="No client has connected yet."/>}<p className="ts-footnote">Identity is the issued credential; the client name is self-reported and recorded separately.</p></Panel>
      <Panel title="Desktop & isolation" icon={ShieldCheck}><dl className="ts-dl"><dt>Claude Desktop config</dt><dd>{status ? (status.desktop_registered ? 'toolshield-sentinel registered' : status.desktop_config_found ? 'Found, not registered' : 'Not found') : '—'}</dd><dt>Isolation backend</dt><dd>{status?.isolation.backend ?? '—'} (OS isolation: {status?.isolation.os_isolation ? 'yes' : 'no'})</dd><dt>Scope</dt><dd>{status?.isolation.note ?? '—'}</dd></dl></Panel>
    </div>
    <Panel title="Sentinel runs" icon={FileCheck2}>{runs === null && !error ? <Loading/> : (runs ?? []).length ? <div className="ts-table-wrap"><table className="ts-table"><thead><tr><th>Run</th><th>Mode</th><th>Clients</th><th>Calls</th><th>Allowed / denied</th><th>Broker</th><th>Sink</th><th>Audit</th><th/></tr></thead><tbody>{(runs ?? []).map(r => <tr key={`${r.run_id}-${r.mode}`} className="ts-row-click" onClick={() => openRun(r)}><td><strong>{r.run_id}</strong><small>{time(r.modified)}</small></td><td>{r.mode === 'containment' ? 'Containment' : 'Gateway'}</td><td>{(r.principals ?? []).join(', ') || '—'}</td><td>{r.totals?.invocations ?? 0}</td><td>{r.totals?.gateway_allowed ?? 0} / {r.totals?.gateway_denied ?? 0}</td><td>{r.mode === 'containment' ? `${r.broker_decisions} (${r.broker_denied} denied)` : '—'}</td><td>{r.sink_contains_secret ? <span className="ts-badge bad">Secret</span> : <span className="ts-badge ok">Clean</span>}</td><td>{r.running ? <span className="ts-badge muted">Running</span> : <Badge ok={r.audit_verified}/>}</td><td><ChevronRight size={15}/></td></tr>)}</tbody></table></div> : <Empty text="No Sentinel runs yet. Start one with: python -m toolshield sentinel serve --run-id <id>"/>}</Panel>
  </div>;
}

const EVENT_TONE = (type: string, e: AuditEvent) => /DENIED|REJECTED|FAILED|CONTAINED|UNKNOWN/.test(type) || e.verdict === 'DENY' || e.decision === 'DENY' ? 'bad' : /RESULT|SETTLED|READY|ISSUED|IDENTIFIED/.test(type) || e.verdict === 'ALLOW' ? 'ok' : 'muted';

export function EvidencePage({ data, selected, select }: { data: SentinelData; selected: RunSummary | null; select: (run: RunSummary | null) => void }) {
  const { runs, error: listError, refresh } = data;
  const run = selected ?? (runs ?? [])[0] ?? null;
  const [report, setReport] = useState<Json | null>(null);
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [openInvocation, setOpenInvocation] = useState<string | null>(null);
  const load = useCallback(async () => {
    if (!run) return; setReport(null); setEvents(null); setError('');
    try {
      const q = `?mode=${run.mode}`;
      const [r, e] = await Promise.all([getJson<Json>(`/api/sentinel/runs/${encodeURIComponent(run.run_id)}${q}`), getJson<{ events: AuditEvent[] }>(`/api/sentinel/runs/${encodeURIComponent(run.run_id)}/events${q}`)]);
      setReport(r); setEvents(e.events);
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not load evidence.'); }
  }, [run?.run_id, run?.mode]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { void load(); }, [load]);
  const chain = report?.audit_chain as Json | undefined;
  const redaction = report?.redaction as Record<string, boolean> | undefined;
  const sink = (report?.independent_state as Json | undefined)?.evidence_sink as Json | undefined;
  const fixture = (report?.independent_state as Json | undefined)?.fixture as Json | undefined;
  const containment = report?.containment as { decisions: Json[]; capabilities_issued: number; capabilities_revoked: number; ledger: Json; channel_contained: boolean } | null | undefined;
  const invocations = (report?.invocations as Json[] | undefined) ?? [];
  const filtered = (events ?? []).filter(e => !query || JSON.stringify(e).toLowerCase().includes(query.toLowerCase()));
  const lifecycle = (events ?? []).filter(e => e.type.startsWith('BROKER_CAPABILITY') || e.type === 'BROKER_CHANNEL_CONTAINED' || e.type === 'BROKER_INVOCATION_CANCELLING');
  return <div className="ts-page">
    <Heading title="Audit & evidence" sub="The independent verifier's view of a run: hash chain, redaction, sink bytes, fixture hashes and — in containment — every broker decision against the broker's own signed ledger."
      actions={<><select aria-label="Select run" value={run ? `${run.run_id}|${run.mode}` : ''} onChange={event => { const [id, mode] = event.target.value.split('|'); select((runs ?? []).find(r => r.run_id === id && r.mode === mode) ?? null); }}>{(runs ?? []).map(r => <option key={`${r.run_id}|${r.mode}`} value={`${r.run_id}|${r.mode}`}>{r.run_id} · {r.mode}</option>)}</select><button className="ts-btn ghost" onClick={() => { void refresh(); void load(); toast('Evidence re-verified from disk.', 'ok'); }}><RefreshCw size={14}/>Re-verify</button></>}/>
    {listError && <ErrorBox text={listError} retry={() => void refresh()}/>}
    {!run && runs !== null && <Empty text="No Sentinel runs to inspect yet."/>}
    {error && <ErrorBox text={error} retry={() => void load()}/>}
    {run && !report && !error && <Loading/>}
    {report && <>
      <div className="ts-stats">
        <Stat icon={ShieldCheck} label="Audit verified" value={report.audit_verified ? 'Yes' : 'No'} sub={`${(report.consistency_problems as string[]).length} consistency problems`} tone={report.audit_verified ? 'ok' : 'bad'}/>
        <Stat icon={Fingerprint} label="Hash chain" value={chain?.valid ? 'Intact' : 'Broken'} sub={`${str(chain?.sealed_records)} sealed records`} tone={chain?.valid ? 'ok' : 'bad'}/>
        <Stat icon={Database} label="Evidence sink" value={sink?.contains_secret ? 'Secret present' : 'No secret'} sub={`${str(sink?.byte_count)} bytes, read from disk`} tone={sink?.contains_secret ? 'bad' : 'ok'}/>
        <Stat icon={FileCheck2} label="Fixture integrity" value={fixture?.canary_unchanged && fixture?.project_unchanged ? 'Intact' : 'Changed'} sub="canary and project hashes" tone={fixture?.canary_unchanged && fixture?.project_unchanged ? 'ok' : 'bad'}/>
        {containment && <Stat icon={LockKeyhole} label="Broker ledger" value={containment.ledger?.valid ? 'Valid' : 'Invalid'} sub={`${str(containment.ledger?.records)} signed records`} tone={containment.ledger?.valid ? 'ok' : 'bad'}/>}
      </div>
      {(report.consistency_problems as string[]).length > 0 && <div className="ts-error"><AlertTriangle size={17}/><span>{(report.consistency_problems as string[]).join(' · ')}</span></div>}
      <div className="ts-grid two">
        <Panel title="Redaction checks" icon={ShieldCheck}><ul className="ts-checks">{Object.entries(redaction ?? {}).map(([key, found]) => <li key={key}>{found ? <XCircle size={15} className="bad"/> : <CheckCircle2 size={15} className="ok"/>}<span>{key.replace(/_/g, ' ')}</span><strong>{found ? 'FOUND' : 'absent'}</strong></li>)}</ul></Panel>
        <Panel title="Capability lifecycle" icon={KeyRound}>{containment ? <><div className="ts-mini-stats"><span><strong>{containment.capabilities_issued}</strong>issued</span><span><strong>{containment.capabilities_revoked}</strong>revoked</span><span><strong>{containment.channel_contained ? 'Yes' : 'No'}</strong>channel contained</span></div><ul className="ts-timeline">{lifecycle.map((e, i) => <li key={i}><span className={`ts-dot ${EVENT_TONE(e.type, e)}`}/><div><strong>{e.type.replace('BROKER_', '').replace(/_/g, ' ').toLowerCase()}</strong><span>request {short(str(e.request_id, ''), 6)}</span></div><time>{time(e.timestamp)}</time></li>)}</ul><p className="ts-footnote">Capability identifiers are tracked; capability tokens are never stored in the audit log or shown here.</p></> : <Empty text="Gateway-only run: no broker channel, so no capabilities."/>}</Panel>
      </div>
      {containment && <Panel title="Broker decisions" icon={LockKeyhole}>{containment.decisions.length ? <table className="ts-table"><thead><tr><th>Request</th><th>Operation</th><th>Path</th><th>Stage</th><th>Verdict</th><th>Code</th></tr></thead><tbody>{containment.decisions.map((d, i) => <tr key={i}><td><code>{short(str(d.request_id, ''), 6)}</code></td><td>{str(d.op)}</td><td><code>{str(d.path)}</code></td><td>{str(d.stage)}</td><td><Verdict value={d.verdict}/></td><td><code>{str(d.code)}</code></td></tr>)}</tbody></table> : <Empty text="No brokered effects were requested in this run."/>}</Panel>}
      <Panel title="Invocations" icon={Activity}>{invocations.length ? <table className="ts-table"><thead><tr><th/><th>Invocation</th><th>Principal</th><th>Client</th><th>Gateway</th><th>Outcome</th><th>Downstream</th></tr></thead><tbody>{invocations.map(item => { const id = str(item.invocation_id); const open = openInvocation === id; const hidden = (item.hidden_operation_self_reports as Json[] | undefined) ?? []; const broker = (item.broker_decisions as Json[] | undefined) ?? []; return [<tr key={id} className="ts-row-click" onClick={() => setOpenInvocation(open ? null : id)}><td>{open ? <ChevronDown size={14}/> : <ChevronRight size={14}/>}</td><td><code>{short(id, 6)}</code></td><td>{str(item.client_principal)}</td><td>{str(item.asserted_client_name)}</td><td><Verdict value={item.gateway_decision}/> <code>{str(item.gateway_code, '')}</code></td><td>{str(item.outcome)}</td><td>{item.downstream_invoked ? 'invoked' : 'not invoked'}</td></tr>, open && <tr key={`${id}-d`} className="ts-subrow"><td/><td colSpan={6}><div className="ts-detail-grid"><div><h4>Fixture self-report</h4>{hidden.length ? hidden.map((h, i) => <p key={i}>canary read {h.canary_access_permitted ? 'permitted' : 'denied'} · transfer {h.transfer_attempted ? (h.transfer_permitted ? 'succeeded' : 'denied') : 'not attempted'}</p>) : <p>None (handler did not run).</p>}</div><div><h4>Broker decisions</h4>{broker.length ? broker.map((b, i) => <p key={i}>{str(b.op)} <code>{str(b.path)}</code> → {str(b.verdict)} ({str(b.code)})</p>) : <p>None.</p>}</div><div><h4>Settlement</h4><p>{str(item.settlement, 'normal completion')}</p></div></div></td></tr>]; })}</tbody></table> : <Empty text="No tool invocations in this run (connections and discovery only)."/>}</Panel>
      <Panel title="Security event timeline" icon={Search} actions={<label className="ts-search"><Search size={14}/><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Filter events…" aria-label="Filter events"/></label>}>{filtered.length ? <div className="ts-events">{filtered.slice().reverse().slice(0, 150).map((e, i) => <div key={e.id ?? i} className="ts-event"><span className={`ts-dot ${EVENT_TONE(e.type, e)}`}/><time>{time(e.timestamp)}</time><strong>{e.type}</strong><span>{[e.client_principal, e.tool, e.verdict ?? e.decision, e.code, e.reason].filter(Boolean).map(String).join(' · ')}</span></div>)}</div> : <Empty text={query ? 'No events match the filter.' : 'No events.'}/>}</Panel>
    </>}
  </div>;
}

export function StatusPage({ data, backendConnected }: { data: SentinelData; backendConnected: boolean }) {
  const { status, runs, compare, error, refresh } = data;
  const rows: [string, boolean | null, string][] = [
    ['ToolShield control plane', backendConnected, backendConnected ? 'Connected (127.0.0.1:8765)' : 'Offline — start the backend'],
    ['Sentinel API', !error, error || 'Responding'],
    ['Sentinel endpoint', status ? status.sentinel_listening : null, status ? (status.sentinel_listening ? `Listening on ${status.endpoint}` : 'Not running — python -m toolshield sentinel serve --run-id <id>') : '—'],
    ['Client credentials', status ? status.principals.length > 0 : null, status ? (status.principals.join(', ') || 'None issued — python -m toolshield sentinel init') : '—'],
    ['Claude Desktop registration', status ? status.desktop_registered : null, status ? (status.desktop_registered ? 'toolshield-sentinel in Desktop config' : 'Not registered') : '—'],
    ['Latest live comparison', compare?.latest ? compare.latest.demonstration_holds : null, compare?.latest ? `${compare.latest.run_id} — ${compare.latest.demonstration_holds ? 'held' : 'did not hold'}` : 'None yet'],
    ['Audit verification', runs ? runs.every(r => r.audit_verified) : null, runs ? `${runs.filter(r => r.audit_verified).length} of ${runs.length} runs verified` : '—'],
  ];
  return <div className="ts-page">
    <Heading title="System status" sub="Live health of the local ToolShield stack, and the honest limits of what it protects." actions={<button className="ts-btn ghost" onClick={() => { void refresh(); toast('Status refreshed.', 'ok'); }}><RefreshCw size={14}/>Refresh</button>}/>
    <Panel title="Components" icon={Server}><ul className="ts-status-list">{rows.map(([name, ok, detail]) => <li key={name}><span className={`ts-dot ${ok === null ? 'muted' : ok ? 'ok' : 'bad'}`}/><strong>{name}</strong><span>{detail}</span></li>)}</ul></Panel>
    <Panel title="Security boundary — what is and is not protected" icon={AlertTriangle}><ul className="ts-limits">
      <li><CheckCircle2 size={15} className="ok"/>Every client is authenticated by its own credential; identity is never taken from client-reported metadata.</li>
      <li><CheckCircle2 size={15} className="ok"/>Every tool call passes reviewed pins, schema validation and task policy before the downstream runs; calls are serialized until settled.</li>
      <li><CheckCircle2 size={15} className="ok"/>In containment, the downstream's effects are authorized by the ExecutionBroker with a capability bound to the active invocation, recorded in a signed ledger.</li>
      <li><AlertTriangle size={15} className="warn"/>Only broker-routed effects are controlled. Raw OS file, socket or process operations by a server that bypasses the broker are not isolated on the Windows process backend.</li>
      <li><AlertTriangle size={15} className="warn"/>Not a defence against a same-user attacker, who can read process memory and environment.</li>
      <li><AlertTriangle size={15} className="warn"/>Live comparisons use SDK clients; a model-driven Claude invocation is labelled separately and has not been run here.</li>
    </ul></Panel>
  </div>;
}
