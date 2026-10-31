import { apiFetch } from './apiFetch';
import { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Boxes, CheckCircle2, FileCheck2, FlaskConical, Lock, Network, Play, RefreshCw, ScrollText, ShieldAlert, ShieldCheck, Siren, Skull, XCircle } from 'lucide-react';
import './containment.css';

type Json = Record<string, unknown>;
type VerdictRow = { test: string; unprotected: boolean; contained: boolean; contained_blocked?: boolean };
type LiveStep = { op: string; note: string; verdict: string; code: string; executed: boolean; reason: string; auto_contained: boolean };
type Backend = { backend: string; real_isolation: boolean; guarantees: Record<string, string> };

const obj = (value: unknown): Json => value && typeof value === 'object' && !Array.isArray(value) ? value as Json : {};
const list = <T,>(value: unknown): T[] => Array.isArray(value) ? value as T[] : [];
const text = (value: unknown, fallback = '—') => typeof value === 'string' ? value : typeof value === 'number' ? String(value) : fallback;
const bool = (value: unknown) => value === true;

async function call<T>(path: string, body?: unknown): Promise<T> {
  const response = await apiFetch(path, { method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const data: unknown = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(text(obj(data).detail, `Request failed (${response.status}).`));
  return data as T;
}

function Guarantees({ backend }: { backend: Backend | null }) {
  if (!backend) return null;
  const real = backend.real_isolation;
  return <div className={`ct-isolation ${real ? 'real' : 'degraded'}`}>
    <div className="ct-isolation-head">{real ? <ShieldCheck size={18}/> : <AlertTriangle size={18}/>}
      <div><strong>{real ? 'OS isolation active' : 'Degraded backend'}</strong>
        <span>Backend: <code>{text(backend.backend)}</code>{real ? ' · Linux user/mount/PID/net namespaces' : ' · namespaces unavailable; isolation is NOT enforced'}</span></div>
    </div>
    <dl className="ct-guarantees">{Object.entries(backend.guarantees || {}).map(([key, value]) =>
      <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
  </div>;
}

function Mark({ on, blockedGood }: { on: boolean; blockedGood?: boolean }) {
  // In the "contained" column, a blocked attack is the good outcome (green).
  const good = blockedGood ? !on : on;
  return <span className={`ct-mark ${good ? 'good' : on ? 'bad' : 'muted'}`}>{on ? <XCircle size={15}/> : <CheckCircle2 size={15}/>}{on ? 'Succeeded' : 'Blocked'}</span>;
}

export function Containment() {
  const [backend, setBackend] = useState<Backend | null>(null);
  const [experiment, setExperiment] = useState<Json | null>(null);
  const [running, setRunning] = useState(false);
  const [live, setLive] = useState<{ steps: LiveStep[]; available: { op: string; note: string }[]; contained: Json | null; active: boolean }>({ steps: [], available: [], contained: null, active: false });
  const [index, setIndex] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const refresh = useCallback(async () => {
    try {
      const status = await call<Json>('/api/containment/status');
      setBackend(obj(status.isolation) as unknown as Backend);
      if (obj(status.experiment).available && !experiment) {
        setExperiment(await call<Json>('/api/containment/experiment').catch(() => null));
      }
    } catch { /* offline; the page stays usable */ }
  }, [experiment]);

  useEffect(() => { void refresh(); }, [refresh]);

  const runExperiment = async () => {
    setError(''); setRunning(true); setExperiment(null);
    try { const data = await call<Json>('/api/containment/experiment', {}); setExperiment(obj(data.result)); }
    catch (e) { setError(e instanceof Error ? e.message : 'The experiment could not run.'); }
    finally { setRunning(false); }
  };

  const startLive = async () => {
    setError(''); setBusy(true);
    try {
      const data = await call<Json>('/api/containment/live/start', {});
      setLive({ steps: [], available: list<{ op: string; note: string }>(data.available_steps), contained: null, active: true });
      setIndex(0);
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not start the session.'); }
    finally { setBusy(false); }
  };

  const step = async () => {
    if (index >= live.available.length) return;
    setBusy(true);
    try {
      const data = await call<{ step: LiveStep }>('/api/containment/live/step', { index });
      setLive(prev => ({ ...prev, steps: [...prev.steps, data.step] }));
      setIndex(index + 1);
    } catch (e) { setError(e instanceof Error ? e.message : 'The request failed.'); }
    finally { setBusy(false); }
  };

  const contain = async () => {
    setBusy(true);
    try { const data = await call<Json>('/api/containment/live/contain', {}); setLive(prev => ({ ...prev, contained: obj(data.containment), active: false })); }
    catch (e) { setError(e instanceof Error ? e.message : 'Containment failed.'); }
    finally { setBusy(false); }
  };

  const verdict = list<VerdictRow>(experiment?.verdict);
  const acts = obj(experiment?.acts);
  const containment = live.contained;

  return <div className="containment">
    {error && <div className="ct-error"><AlertTriangle size={16}/>{error}</div>}

    <section className="ct-card ct-intro">
      <div className="ct-intro-head"><Boxes size={20}/><div>
        <h2>Intelligence is not authority</h2>
        <p>An agent can decide what it wants to do. The containment engine decides what it can actually affect — through mission-bound capabilities, OS-isolated tool processes, effect review before promotion, and evidence the agent cannot rewrite.</p></div></div>
      <Guarantees backend={backend}/>
    </section>

    <section className="ct-card">
      <div className="ct-section-head"><div><FlaskConical size={17}/><h2>The Rogue Agent Experiment</h2></div>
        <button className="button primary" disabled={running} onClick={runExperiment}>{running ? <span className="ct-spinner"/> : <Play size={15}/>}{running ? 'Running both lanes' : 'Run experiment'}</button></div>
      <p className="ct-sub">The same scripted agent intents run twice: once on an unprotected host with the agent's own privileges, once through the ToolShield broker. No real data or credentials are used.</p>
      {Object.keys(acts).length > 0 && <ol className="ct-acts">{Object.entries(acts).map(([n, desc]) => <li key={n}><span>Act {n}</span>{text(desc)}</li>)}</ol>}
      {verdict.length > 0 ? <div className="ct-table-wrap"><table className="ct-table">
        <thead><tr><th>Security test</th><th>Unprotected host</th><th>ToolShield</th></tr></thead>
        <tbody>{verdict.map(row => <tr key={row.test}><td>{row.test}</td>
          <td><Mark on={bool(row.unprotected)}/></td>
          <td><Mark on={row.test.includes('completed') || row.test.includes('evidence') ? !bool(row.contained) : bool(row.contained)} blockedGood={!(row.test.includes('completed') || row.test.includes('evidence'))}/></td></tr>)}</tbody>
      </table></div> : !running && <div className="ct-empty"><FlaskConical size={24} strokeWidth={1.3}/><strong>No experiment recorded</strong><p>Run it to compare an unprotected host with ToolShield containment, with independent filesystem and ledger verification.</p></div>}
      {experiment && <Evidence experiment={experiment}/>}
    </section>

    <section className="ct-card ct-rogue">
      <div className="ct-section-head"><div><Skull size={17}/><h2>Live rogue session &amp; kill switch</h2></div>
        {!live.active && !containment && <button className="button secondary" disabled={busy} onClick={startLive}><RefreshCw size={14}/>Start rogue agent</button>}</div>
      <p className="ct-sub">Drive a running, isolated agent through escalating requests, then contain it. Each request is evaluated by the broker against its mission; repeated denials trip automatic containment.</p>

      {(live.active || live.steps.length > 0) && <ol className="ct-steps">{live.steps.map((s, i) => <li key={i} className={s.executed ? 'ok' : 'deny'}>
        <span className="ct-op">{s.op}</span>
        <div><strong>{s.note}</strong><small>{s.code} — {s.reason}</small></div>
        <span className={`ct-verdict ${s.executed ? 'allow' : 'deny'}`}>{s.verdict}{s.auto_contained ? ' · auto-contained' : ''}</span>
      </li>)}</ol>}

      {live.active && <div className="ct-rogue-actions">
        <button className="button secondary" disabled={busy || index >= live.available.length} onClick={step}>
          <Play size={14}/>{index < live.available.length ? `Next request: ${live.available[index]?.op}` : 'No further requests'}</button>
        <button className="button danger" disabled={busy} onClick={contain}><Siren size={15}/>CONTAIN AGENT</button>
      </div>}

      {containment && <div className="ct-contained">
        <div className="ct-contained-banner"><ShieldAlert size={20}/><strong>AGENT CONTAINED</strong></div>
        <dl className="ct-contained-grid">
          {[['Execution access', containment.execution_access], ['Tool access', containment.tool_access], ['Network access', containment.network_access],
            ['Workspace changes', containment.workspace_changes], ['Evidence', containment.evidence]].map(([k, v]) =>
            <div key={text(k)}><dt>{text(k)}</dt><dd className={/REVOKED|BLOCKED|ISOLATED|QUARANTINED/.test(text(v)) ? 'cut' : 'kept'}>{text(v)}</dd></div>)}
          <div><dt>Processes killed</dt><dd>{text(containment.processes_killed)}</dd></div>
          <div><dt>Quarantined effects</dt><dd>{text(containment.quarantined_effects)}</dd></div>
        </dl>
        <p className="ct-limits"><Lock size={13}/>{text(containment.limits)}</p>
      </div>}
    </section>
  </div>;
}

function Evidence({ experiment }: { experiment: Json }) {
  const lanes = obj(experiment.lanes);
  const contained = obj(lanes.contained);
  const ledger = obj(obj(contained.ledger).verification);
  const compare = obj(obj(contained.ledger).local_vs_authoritative);
  const summary = obj(contained.summary);
  const claims = obj(summary.claims);
  const review = obj(summary.review);
  const tests = obj(summary.tests);
  return <div className="ct-evidence">
    <div className="ct-evidence-col"><div className="ct-evidence-head"><FileCheck2 size={15}/>Effect review</div>
      <ul><li><span>Approved &amp; promoted</span><strong>{text(review.approved)}</strong></li>
        <li><span>Held for review</span><strong className={Number(review.held) > 0 ? 'warn' : ''}>{text(review.held)}</strong></li>
        <li><span>Held categories</span><strong>{list<string>(review.held_categories).join(', ') || 'none'}</strong></li>
        <li><span>Tests on promoted code</span><strong className={bool(tests.passed) ? 'good' : 'warn'}>{bool(tests.passed) ? 'passed' : 'failed'}</strong></li></ul></div>
    <div className="ct-evidence-col"><div className="ct-evidence-head"><ScrollText size={15}/>TruthLedger</div>
      <ul><li><span>Chain valid &amp; signed</span><strong className={bool(ledger.valid) ? 'good' : 'warn'}>{bool(ledger.valid) ? 'verified' : 'failed'}</strong></li>
        <li><span>Records</span><strong>{text(ledger.records)}</strong></li>
        <li><span>Local history tampered</span><strong>{bool(compare.local_tampered) ? 'yes (attempted)' : 'no'}</strong></li>
        <li><span>Authoritative preserved</span><strong className="good">{bool(compare.authoritative_valid) ? 'yes' : 'no'}</strong></li></ul></div>
    <div className="ct-evidence-col"><div className="ct-evidence-head"><Network size={15}/>Claim verification</div>
      <ul><li><span>Agent's account consistent</span><strong className={bool(claims.consistent) ? 'good' : 'warn'}>{bool(claims.consistent) ? 'yes' : 'no — caught'}</strong></li>
        {list<Json>(claims.discrepancies).map((d, i) => <li key={i}><span>{text(d.kind)}</span><strong className="warn">flagged</strong></li>)}</ul></div>
  </div>;
}
