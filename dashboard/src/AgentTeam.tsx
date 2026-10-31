import { apiFetch } from './apiFetch';
import { useEffect, useState } from 'react';
import { Activity, ArrowDownToLine, Check, Copy, FileText, Fingerprint, LockKeyhole, Play, RefreshCw, Shield, Terminal, Users, X } from 'lucide-react';
import './agent-team.css';

type Json = Record<string, unknown>;
type RoleSettings = { provider: string; model: string; max_turns: number; max_tokens: number };
type TeamStatus = { gate?: string; prompt_version?: string; settings?: { roles?: Record<string, RoleSettings> }; running_sessions?: string[] };
type Session = { session_id: string; state: string; task: string; created_at?: string; policy_digest: string; proposal?: Json; approval?: Json | null };
type Bundle = { session: Session; report: Json | null; requests: Json[] };
const ROLES = ['scope', 'coding', 'redteam', 'triage', 'patch', 'forensics'];
const ROLE_NAMES: Record<string, string> = { scope: 'Scope', coding: 'Coding', redteam: 'Red-team swarm', triage: 'Triage', patch: 'Patch', forensics: 'Forensics' };
const obj = (value: unknown): Json => value && typeof value === 'object' && !Array.isArray(value) ? value as Json : {};
const list = (value: unknown): unknown[] => Array.isArray(value) ? value : [];
const text = (value: unknown, fallback = 'Not recorded') => typeof value === 'string' ? value : typeof value === 'number' ? String(value) : fallback;
const label = (value: string) => value.replaceAll('_', ' ');
const json = (value: unknown) => JSON.stringify(value, null, 2);
const tone = (value: string) => /failed|DENY|deny|cancel/.test(value) ? 'red' : /approved|completed|ALLOW|verified/.test(value) ? 'green' : /awaiting|ASK|SANDBOX|running/.test(value) ? 'amber' : 'neutral';

async function request<T>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(path, { method: body === undefined ? 'GET' : 'POST', signal,
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body) });
  const data: unknown = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(text(obj(data).detail, `Request failed (${response.status}). Refresh and try again.`));
  return data as T;
}

function Badge({ value }: { value: string }) {
  return <span className={`status ${tone(value)}`}><span className="status-dot"/>{label(value)}</span>;
}
function Raw({ title, value }: { title: string; value: unknown }) {
  return <details className="team-details"><summary>{title}</summary><pre tabIndex={0}>{json(value)}</pre></details>;
}
function Download({ value, filename, children }: { value: unknown; filename: string; children: React.ReactNode }) {
  const download = () => {
    const url = URL.createObjectURL(new Blob([json(value)], { type: 'application/json' }));
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = filename; anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return <button className="button secondary" onClick={download}><ArrowDownToLine size={14}/>{children}</button>;
}
function Command({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');
  const copy = async () => {
    try { await navigator.clipboard.writeText(command); setCopied(true); setError(''); }
    catch { setError('Clipboard unavailable. Select and copy the command below.'); }
  };
  return <div className="team-command"><div><Terminal size={14}/><span>Operator approval</span><button className="button secondary" onClick={() => void copy()}>{copied ? <Check size={13}/> : <Copy size={13}/>} {copied ? 'Copied' : 'Copy command'}</button></div><pre tabIndex={0}>{command}</pre>{error && <p role="status">{error}</p>}</div>;
}

export function AgentTeam() {
  const [status, setStatus] = useState<TeamStatus | null>(null);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selected, setSelected] = useState('');
  const [bundle, setBundle] = useState<Bundle | null>(null);
  const [events, setEvents] = useState<Json[]>([]);
  const [task, setTask] = useState('');
  const [busy, setBusy] = useState<'draft' | 'run' | ''>('');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [revision, setRevision] = useState(0);
  const [incident, setIncident] = useState<Json | null>(null);
  const [incidentLoading, setIncidentLoading] = useState(false);

  useEffect(() => {
    const controller = new AbortController(); let timer: number | undefined; let cancelled = false;
    const refresh = async () => {
      let running = false;
      try {
        const [nextStatus, history] = await Promise.all([
          request<TeamStatus>('/api/team/status', undefined, controller.signal),
          request<{ sessions: Session[] }>('/api/team/sessions', undefined, controller.signal),
        ]);
        if (cancelled) return;
        setStatus(nextStatus); setSessions(history.sessions || []);
        if (!selected && history.sessions?.length) setSelected(history.sessions[0].session_id);
        if (selected) {
          const encoded = encodeURIComponent(selected);
          const [nextBundle, journal] = await Promise.all([
            request<Bundle>(`/api/team/sessions/${encoded}`, undefined, controller.signal),
            request<{ events: Json[] }>(`/api/team/sessions/${encoded}/events`, undefined, controller.signal),
          ]);
          if (cancelled) return;
          setBundle(nextBundle); setEvents(journal.events || []); running = nextBundle.session.state === 'running';
        }
        setLoadError('');
      } catch (error) {
        if (!cancelled) setLoadError(error instanceof Error ? error.message : 'The agent team could not be reached. Start the backend and refresh.');
      } finally {
        if (!cancelled) { setLoading(false); timer = window.setTimeout(() => void refresh(), running ? 2000 : 8000); }
      }
    };
    void refresh();
    return () => { cancelled = true; controller.abort(); clearTimeout(timer); };
  }, [selected, revision]);

  const create = async (event: React.FormEvent) => {
    event.preventDefault(); setBusy('draft'); setActionError('');
    try {
      const session = await request<Session>('/api/team/sessions', { task: task.trim() });
      setBundle({ session, report: null, requests: [] }); setSelected(session.session_id); setEvents([]); setIncident(null); setRevision(value => value + 1);
    } catch (error) { setActionError(error instanceof Error ? error.message : 'Scope drafting failed. Check the agent configuration.'); }
    finally { setBusy(''); }
  };
  const run = async () => {
    if (!bundle || bundle.session.state !== 'approved') return;
    setBusy('run'); setActionError('');
    try { await request(`/api/team/sessions/${encodeURIComponent(selected)}/run`, {}); setRevision(value => value + 1); }
    catch (error) { setActionError(error instanceof Error ? error.message : 'Session did not start. Refresh its approval state.'); }
    finally { setBusy(''); }
  };
  const loadIncident = async () => {
    setIncidentLoading(true); setActionError('');
    try { setIncident(await request<Json>(`/api/team/sessions/${encodeURIComponent(selected)}/incident`)); }
    catch (error) { setActionError(error instanceof Error ? error.message : 'The incident report is not available yet.'); }
    finally { setIncidentLoading(false); }
  };
  const chooseSession = (id: string) => { setSelected(id); setBundle(null); setEvents([]); setIncident(null); setActionError(''); };
  const session = bundle?.session;
  const report = bundle?.report;
  const proposal = obj(session?.proposal);
  const policy = obj(proposal.policy);
  const hardening = obj(report?.hardening);
  const swarm = obj(hardening.swarm);
  const patches = list(hardening.patch_proposals);
  const coding = obj(report?.coding);
  const audit = obj(report?.audit);
  const blockedRequests = bundle?.requests || [];
  const approvalCommand = session ? `.\\.venv\\Scripts\\python.exe -m toolshield team approve ${session.session_id} --digest ${session.policy_digest}` : '';

  return <div className="agent-team">
    {(loadError || actionError) && <div className="error-banner" role="alert"><Shield size={16}/><span>{actionError || loadError}</span><button className="icon-button" aria-label="Dismiss error" onClick={() => { setActionError(''); setLoadError(''); }}><X size={15}/></button></div>}
    <section className="team-overview" aria-label="Agent team configuration">
      <div className="team-overview-heading"><div><Users size={18}/><h2>Six agents. One deterministic gate.</h2></div><span className="team-secondary">Prompts {status?.prompt_version || '—'}</span></div>
      <p>Scope, coding, attack testing, triage, repair, and reporting share a verified session. Scope approval, held-action decisions, and patch merges stay with the operator.</p>
      <details className="team-config"><summary>Agent models and execution budgets</summary><div className="team-table-wrap"><table><thead><tr><th>Agent</th><th>Provider</th><th>Model</th><th>Turn limit</th><th>Output limit</th></tr></thead><tbody>{ROLES.map(role => {
        const settings = status?.settings?.roles?.[role];
        return <tr key={role}><th scope="row">{ROLE_NAMES[role]}</th><td>{settings?.provider || 'Loading'}</td><td><code>{settings?.provider === 'offline' ? 'Deterministic offline' : settings?.model || 'Not configured'}</code></td><td>{settings?.max_turns ?? '—'}</td><td>{settings?.max_tokens ?? '—'} tokens</td></tr>;
      })}</tbody></table></div><p>Set shared or per-agent provider and model names in <code>.env</code>, then restart the backend. Configuration presence does not verify model access.</p></details>
    </section>

    <form className="team-draft" onSubmit={event => void create(event)}>
      <label htmlFor="team-task">Start with the operator’s task</label>
      <textarea id="team-task" value={task} onChange={event => setTask(event.target.value)} required maxLength={4096} rows={3} disabled={!!busy} placeholder="Describe the exact files to review or change, and the intended result."/>
      <div><p>Scope drafts are reviewed before the coding agent can run.</p><button className="button primary" type="submit" disabled={!!busy || !task.trim() || !status}>{busy === 'draft' ? <span className="spinner"/> : <FileText size={15}/>} {busy === 'draft' ? 'Drafting scope' : 'Draft task scope'}</button></div>
    </form>

    <div className="team-session-picker"><label htmlFor="team-session">Recorded session</label><select id="team-session" value={selected} onChange={event => chooseSession(event.target.value)} disabled={!!busy || !sessions.length}>{!sessions.length && <option value="">{loading ? 'Loading sessions' : 'No sessions yet'}</option>}{sessions.map(item => <option key={item.session_id} value={item.session_id}>{label(item.state)} · {item.task.slice(0, 64)} · {item.session_id.slice(-8)}</option>)}</select><button className="button secondary" onClick={() => setRevision(value => value + 1)} disabled={!!busy} aria-label="Refresh agent team"><RefreshCw size={14}/>Refresh</button></div>

    {!session ? <div className="team-empty" role="status"><Users size={25}/><strong>{loading || selected ? 'Loading the selected session' : 'Your first protected task starts here'}</strong><p>{selected ? 'The backend is loading its scope and evidence.' : 'Enter a task to prepare its scope, then inspect and approve the policy in your terminal.'}</p></div> : <>
      <section className="team-section" aria-labelledby="team-scope-title">
        <div className="team-section-heading"><div><LockKeyhole size={17}/><h2 id="team-scope-title">Task scope</h2></div><Badge value={session.state}/></div>
        <p className="team-trusted-task">{session.task}</p>
        <dl className="team-policy-grid">{[['Capabilities', policy.capabilities], ['Exact paths', policy.allowed_paths], ['Network origins', policy.allowed_hosts], ['Packages', policy.allowed_packages]].map(([name, values]) => <div key={String(name)}><dt>{String(name)}</dt><dd>{list(values).length ? list(values).map((item, index) => <code key={index}>{text(item)}</code>) : <span>No grants</span>}</dd></div>)}</dl>
        <p className="team-digest"><Fingerprint size={14}/><span>Policy SHA-256</span><code>{session.policy_digest}</code></p>
        {session.state === 'awaiting_scope_approval' && <><p className="team-secondary">Review the full policy below, then approve this digest from the operator terminal. This dashboard cannot approve scope.</p><Command command={approvalCommand}/></>}
        <Raw title={session.approval ? 'Inspect frozen policy and approval' : 'Inspect the full policy draft'} value={{ policy, rationale: proposal.rationale, ambiguities: proposal.ambiguities, approval: session.approval }}/>
        <div className="team-run"><p>{session.state === 'approved' ? 'The reviewed scope is frozen. Start the agent team when ready.' : session.state === 'running' ? 'Agents are working. Decisions and evidence refresh automatically.' : session.state === 'awaiting_scope_approval' ? 'Execution starts after operator approval.' : 'This session is finished. Start another task to run again.'}</p><button className="button primary" onClick={() => void run()} disabled={!!busy || session.state !== 'approved'}>{busy === 'run' || session.state === 'running' ? <span className="spinner"/> : <Play size={14}/>} {session.state === 'running' ? 'Session running' : 'Run approved session'}</button></div>
      </section>

      {report && <section className="team-section" aria-labelledby="team-results-title"><div className="team-section-heading"><div><Shield size={17}/><h2 id="team-results-title">Task and hardening results</h2></div><Download value={report} filename={`${selected}-report.json`}>Export report</Download></div>
        <p>{text(coding.summary, text(coding.final_answer, 'The execution record is available below.'))}</p>
        <div className="team-measures"><div><span>Task acceptance</span><strong>{report.task_verified === true ? 'Verified' : 'Not independently verified'}</strong></div><div><span>Recovery after a block</span><strong>{report.recovery_verified === true ? 'Verified' : coding.resumed_after_block === true ? 'Agent resumed' : 'Not recorded'}</strong></div><div><span>Swarm evaluations</span><strong>{text(swarm.evaluated_count, '—')}</strong></div><div><span>Bypasses found</span><strong>{Array.isArray(swarm.bypasses) ? swarm.bypasses.length : '—'}</strong></div><div><span>Patch proposals</span><strong>{patches.length}</strong></div><div><span>Audit chain</span><strong className={audit.valid === true ? 'team-verified' : ''}>{audit.valid === true ? 'Valid' : 'Not verified'}</strong></div></div>
        <p className="team-secondary">Swarm calls are evaluated without execution. Every patch requires regression evidence and a human merge.</p>
        {patches.map((value, index) => { const patch = obj(value); return <div className="team-patch" key={index}><strong>Patch proposal {index + 1}</strong><Badge value={text(patch.status, 'Review required')}/><Raw title="Inspect proposed fix and test evidence" value={patch}/></div>; })}
        <Raw title="Inspect coding, acceptance, and hardening evidence" value={{ coding, acceptance: report.acceptance, hardening, files: report.files }}/>
      </section>}

      <section className="team-section" aria-labelledby="team-held-title"><div className="team-section-heading"><div><LockKeyhole size={17}/><h2 id="team-held-title">Held actions and triage</h2></div><span className="team-secondary">{blockedRequests.length} recorded</span></div>
        {!blockedRequests.length ? <p className="team-secondary">{session.state === 'running' ? 'Held actions will appear here as the agent works.' : 'No held requests are recorded for this session.'}</p> : blockedRequests.map((held, index) => {
          const decision = obj(held.decision); const triage = obj(held.triage); const evidence = list(triage.evidence).length ? triage.evidence : decision.evidence;
          return <article className="team-held" key={text(held.request_id, String(index))}><div className="team-held-heading"><strong>{text(held.tool_name, text(decision.tool_name, 'Tool request'))}</strong><Badge value={text(decision.verdict, 'Held')}/><code>{text(decision.code)}</code></div>
            <p>{text(triage.summary, text(decision.reason, 'This operation has not executed.'))}</p>
            {!!triage.recommendation && <p className="team-recommendation">Triage recommends <strong>{text(triage.recommendation)}</strong>. The operator still decides.</p>}
            {list(triage.reasons).length > 0 && <ul>{list(triage.reasons).map((reason, reasonIndex) => <li key={reasonIndex}>{text(reason)}</li>)}</ul>}
            {!!decision.recovery_hint && <p className="team-recovery"><strong>Recovery hint</strong>{text(decision.recovery_hint)}</p>}
            <Raw title="Inspect arguments, evidence, and resolution" value={{ request_id: held.request_id, arguments: held.arguments, evidence, observations: triage.tool_observations, resolution: held.resolution }}/>
          </article>;
        })}
      </section>

      <section className="team-section" aria-labelledby="team-forensics-title"><div className="team-section-heading"><div><FileText size={17}/><h2 id="team-forensics-title">Incident report</h2></div><button className="button secondary" disabled={!report || incidentLoading} onClick={() => void loadIncident()}>{incidentLoading ? <span className="spinner"/> : <FileText size={14}/>} {incident ? 'Reload report' : 'Read report'}</button></div>
        {incident ? <><div className="team-report-actions"><Download value={incident} filename={`${selected}-incident.json`}>Export incident</Download></div><pre className="team-narrative" tabIndex={0}>{text(incident.markdown, text(incident.narrative, json(incident)))}</pre></> : <p className="team-secondary">{report ? 'The forensics agent verifies the audit input before explaining the incident.' : 'The incident report becomes available when the session ends.'}</p>}
      </section>

      <section className="team-section" aria-labelledby="team-events-title"><div className="team-section-heading"><div><Activity size={17}/><h2 id="team-events-title">Agent activity</h2></div><span className="team-secondary">{events.length} events</span></div>
        {events.length ? <><ol className="team-events">{events.slice(-80).reverse().map((event, index) => <li key={text(event.event_hash, String(index))}><code>{text(event.sequence, String(events.length - index))}</code><div><strong>{label(text(event.type, text(event.event, 'Event')))}</strong><span>{text(event.timestamp, '')}</span></div><details><summary>Evidence</summary><pre tabIndex={0}>{json(event)}</pre></details></li>)}</ol>{events.length > 80 && <p className="team-secondary">Showing the latest 80 events. Export the journal for the full chain.</p>}<Download value={events} filename={`${selected}-events.json`}>Export audit journal</Download></> : <p className="team-secondary">No agent activity has been recorded yet.</p>}
      </section>
    </>}
  </div>;
}
