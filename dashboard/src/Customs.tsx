import { Fragment, useEffect, useState } from 'react';
import { apiFetch } from './apiFetch';
import { AgentsPanel } from './AgentsPanel';
import { Pill, statusTone, usePolling, verdictTone } from './ui';

type Entry = { passport_id: string; status: string; admission_class: string; expires_at: string; reason: string;
  assessment_id?: string | null };
type Detail = { subject: Record<string, string>; file_grants: { path: string; ops: string[] }[];
  egress_grants: { scheme: string; host: string; port: number }[]; runtime_verified: boolean;
  approved_tools: { name: string; client: string; metadata_digest: string }[] };
type Assessment = { assessment_id: string; tool_id: string; kind: string; verdict: string; coverage: string;
  eligible_for_draft: boolean; rule_hits: { rule: string; severity: string; summary: string }[];
  coverage_gaps: string[]; gap_count: number; mode: string; runs: number; agent_failures: string[];
  analyst_advice: { summary?: string } | null };
type Incident = Record<string, unknown> & { kind?: string; ts?: string };

/** The agents view exists for live five-agent MCP examinations only. */
const hasAgents = (d?: Assessment) => !!d && d.kind === 'mcp_stdio' && d.mode === 'live_model';
const timeOf = (value: unknown) => { const date = new Date(String(value || '')); return Number.isNaN(date.getTime()) ? String(value || '') : date.toLocaleString(); };

function IncidentRow({ row }: { row: Incident }) {
  if (row.kind === 'gateway_denial') return <div className="incident red">
    <span className="incident-kind">Blocked by the runtime boundary</span> · {timeOf(row.ts)}<br/>
    {String(row.reason)}<br/>
    Passport suspended: <strong>{String(row.suspended)}</strong>{row.detected_to_suspended_us !== undefined && <> in {(Number(row.detected_to_suspended_us) / 1000).toFixed(1)} ms</>}
  </div>;
  if (row.kind === 'cell_cleanup') return <div className="incident"><span className="incident-kind">Sandbox cell cleaned up</span> · {timeOf(row.ts)} · {String(row.cleanup_ms)} ms</div>;
  if (row.kind === 'warden_advice') return <div className="incident blue">
    <span className="incident-kind">Warden advice</span> <span className="tag">advisory only</span> · {timeOf(row.ts)}<br/>{String(row.summary)}
  </div>;
  if (row.kind === 'warden_advice_failed') return <div className="incident">
    <span className="incident-kind">Warden unavailable</span> ({String(row.error_type)}) · passport remains {String(row.status_after_advice)}
  </div>;
  return <div className="incident"><span className="incident-kind">{String(row.kind)}</span> · {timeOf(row.ts)}</div>;
}

function Incidents({ passportId }: { passportId: string }) {
  const [rows] = usePolling(`/api/passport/${encodeURIComponent(passportId)}/incidents`,
    v => (v as { incidents: Incident[] }).incidents, [] as Incident[]);
  const shown = rows.filter(r => r.kind !== 'call');
  return <section>
    <h4>Runtime incidents</h4>
    <p className="small" style={{ marginTop: 4 }}>{rows.filter(r => r.kind === 'call').length} recorded tool calls through the gateway.</p>
    {!shown.length ? <p className="note" style={{ marginTop: 8 }}>No denials recorded.</p> : shown.map((row, i) => <IncidentRow key={i} row={row}/>)}
  </section>;
}

function PassportDetail({ entry, decision }: { entry: Entry; decision?: Assessment }) {
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    setDetail(null); setError('');
    const controller = new AbortController();
    void apiFetch(`/api/passport/${encodeURIComponent(entry.passport_id)}`, { signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error('Passport detail unavailable.');
      setDetail(await response.json() as Detail);
    }).catch(e => { if (!controller.signal.aborted) setError(String(e)); });
    return () => controller.abort();
  }, [entry.passport_id]);
  return <section className="card stack">
    <div className="card-head" style={{ marginBottom: 0 }}>
      <div><h2>{decision?.tool_id || entry.passport_id}</h2><p className="sub"><code>{entry.passport_id}</code> · expires {timeOf(entry.expires_at)}</p></div>
      <Pill tone={statusTone(entry.status)}>{entry.status}</Pill>
    </div>
    {entry.status !== 'Active' && entry.reason && <p className="alert">{entry.reason}</p>}
    {error && <p className="alert" role="alert">{error}</p>}
    {!detail && !error && <p className="small">Loading passport…</p>}
    {detail && <>
      <div className="grants">
        <div className="grant"><h4>File access granted</h4><div className="grant-count" style={{ marginTop: 6 }}>{detail.file_grants.length}</div>
          {detail.file_grants.length ? <ul>{detail.file_grants.map(g => <li key={g.path}><code>{g.path}</code> · {g.ops.join(', ')}</li>)}</ul> : <p className="small">No workspace files granted.</p>}</div>
        <div className={`grant ${detail.egress_grants.length ? '' : 'zero'}`}><h4>Network access granted</h4><div className="grant-count" style={{ marginTop: 6 }}>{detail.egress_grants.length}</div>
          {detail.egress_grants.length ? <ul>{detail.egress_grants.map(g => <li key={`${g.scheme}:${g.host}:${g.port}`}><code>{g.scheme}://{g.host}:{g.port}</code></li>)}</ul> : <p className="small">No network destinations granted. Recorded violations and suspension appear below.</p>}</div>
      </div>
      <section><h4>Approved tools</h4><ul>{detail.approved_tools.map(t => <li key={t.client + t.name}><code>{t.name}</code> for {t.client}</li>)}</ul></section>
    </>}
    <Incidents passportId={entry.passport_id}/>
    {hasAgents(decision) && <details open><summary>How the 5 agents examined this tool</summary><AgentsPanel assessmentId={decision!.assessment_id}/></details>}
    {detail && <details><summary>Artifact identity (stored digests)</summary>
      <p className="small">Stored passport details, not a fresh runtime verification. The gateway verifies validity again on every call.</p>
      <dl className="facts" style={{ marginTop: 8 }}>{Object.entries(detail.subject).map(([key, value]) => <Fragment key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd><code>{value}</code></dd></Fragment>)}</dl>
    </details>}
  </section>;
}

export function Customs() {
  const [entries, error] = usePolling('/api/passport', v => (v as { passports: Entry[] }).passports, [] as Entry[]);
  const [decisions, decisionsError] = usePolling('/api/passport/assessments', v => (v as { assessments: Assessment[] }).assessments, [] as Assessment[]);
  const [selected, setSelected] = useState(() => new URLSearchParams(location.hash.split('?')[1] || '').get('passport') || '');
  useEffect(() => {
    const selectLinkedPassport = () => {
      const pid = new URLSearchParams(location.hash.split('?')[1] || '').get('passport');
      if (pid && /^pp-[0-9a-f]{16}$/.test(pid)) setSelected(pid);
    };
    window.addEventListener('hashchange', selectLinkedPassport);
    return () => window.removeEventListener('hashchange', selectLinkedPassport);
  }, []);
  const [open, setOpen] = useState('');
  const byAssessment = new Map(decisions.map(d => [d.assessment_id, d]));
  const toolOf = (entry: Entry) => entry.assessment_id ? byAssessment.get(entry.assessment_id) : undefined;
  const passports = [...entries].sort((a, b) => String(b.expires_at).localeCompare(String(a.expires_at)));
  const current = passports.find(p => p.passport_id === selected);
  return <div className="page">
    <section className="card">
      <h1>Tool Customs</h1>
      <p className="sub">Tools are examined before admission. Passports list exact permissions; runtime enforcement checks each call. Warden explains incidents after suspension.</p>
      {(error || decisionsError) && <p className="alert" role="alert" style={{ marginTop: 14 }}>{error || decisionsError}</p>}
    </section>

    <div className="customs-grid">
      <section className="card">
        <div className="card-head"><div><h2>Passports</h2><p className="sub">Newest first. Select one to see its permissions and incidents.</p></div></div>
        {!passports.length && !error ? <div className="empty">No passports recorded.</div> :
          <div className="table-wrap"><table><thead><tr><th>Tool</th><th>Status</th><th>Expires</th></tr></thead>
            <tbody>{passports.map(entry => <tr key={entry.passport_id} className={`clickable ${selected === entry.passport_id ? 'selected' : ''}`} onClick={() => setSelected(entry.passport_id)}>
              <td><button className="button small" style={{ border: 0, background: 'none', padding: 0, textAlign: 'left' }} onClick={() => setSelected(entry.passport_id)}>
                <strong>{toolOf(entry)?.tool_id || 'Passport'}</strong></button><br/><code>{entry.passport_id}</code>
                {entry.admission_class !== 'real' && <span className="tag" style={{ marginLeft: 6 }}>synthetic test fixture</span>}</td>
              <td><Pill tone={statusTone(entry.status)}>{entry.status}</Pill></td>
              <td className="small">{timeOf(entry.expires_at)}</td></tr>)}</tbody></table></div>}
      </section>
      {current ? <PassportDetail entry={current} decision={toolOf(current)}/> : <div className="empty">Select a passport to see its file and network permissions, runtime incidents and agent evidence.</div>}
    </div>

    <section className="card">
      <div className="card-head"><div><h2>Customs decisions</h2>
        <p className="sub">Verdicts come from deterministic rules over recorded evidence. Agent advice is advisory. Open a row to see what each agent did.</p></div></div>
      {!decisions.length ? <div className="empty">No assessments recorded.</div> : <div className="table-wrap"><table>
        <thead><tr><th>Tool</th><th>Verdict</th><th>Coverage</th><th>Findings</th><th>Admissible</th><th/></tr></thead>
        <tbody>{decisions.map(d => <Fragment key={d.assessment_id}>
          <tr className={hasAgents(d) ? 'clickable' : ''} onClick={() => hasAgents(d) && setOpen(open === d.assessment_id ? '' : d.assessment_id)}>
            <td title={d.assessment_id}><strong>{d.tool_id}</strong><br/><span className="small">{d.kind === 'skill' ? 'Skill' : 'MCP server'} · {d.mode} · {d.runs} runs</span></td>
            <td><Pill tone={verdictTone(d.verdict)}>{d.verdict}</Pill></td>
            <td>{d.coverage}{d.gap_count ? <span className="small"> ({d.gap_count} gaps)</span> : ''}</td>
            <td>{d.rule_hits.length ? d.rule_hits.map(h => <div key={h.rule + h.summary}><strong>{h.rule}</strong> <span className="small">({h.severity})</span></div>) : <span className="small">none</span>}
              {d.agent_failures.length > 0 && <div className="small">Examination stopped: {d.agent_failures.join(', ')}</div>}
              {!hasAgents(d) && d.analyst_advice?.summary && <details onClick={e => e.stopPropagation()}><summary>Analyst advice (advisory)</summary><p>{d.analyst_advice.summary}</p></details>}</td>
            <td>{d.eligible_for_draft ? 'Yes, after human approval' : 'No'}</td>
            <td>{hasAgents(d) && <button className="button small" onClick={e => { e.stopPropagation(); setOpen(open === d.assessment_id ? '' : d.assessment_id); }}>
              {open === d.assessment_id ? 'Hide agents' : 'Show 5 agents'}</button>}</td>
          </tr>
          {open === d.assessment_id && <tr className="expanded-row"><td colSpan={6}><AgentsPanel assessmentId={d.assessment_id}/></td></tr>}
        </Fragment>)}</tbody>
      </table></div>}
    </section>
  </div>;
}
