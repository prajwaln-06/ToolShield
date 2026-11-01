import { useEffect, useState } from 'react';
import { apiFetch } from './apiFetch';
import { AgentsPanel } from './AgentsPanel';

type Entry = { passport_id: string; status: string; admission_class: string; expires_at: string; reason: string };
type Detail = { subject: Record<string, string>; file_grants: { path: string; ops: string[] }[];
  egress_grants: { scheme: string; host: string; port: number }[]; runtime_verified: boolean;
  approved_tools: { name: string; client: string; metadata_digest: string }[] };
type Assessment = { assessment_id: string; tool_id: string; kind: string; verdict: string; coverage: string;
  eligible_for_draft: boolean; rule_hits: { rule: string; severity: string; summary: string }[];
  coverage_gaps: string[]; gap_count: number; mode: string; runs: number; agent_failures: string[];
  analyst_advice: { summary?: string } | null };
type Incident = Record<string, unknown> & { kind?: string; ts?: string };

function usePolling<T>(url: string, pick: (value: unknown) => T, initial: T) {
  const [value, setValue] = useState<T>(initial);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    const refresh = async () => {
      try {
        const response = await apiFetch(url, { signal: controller.signal });
        if (!response.ok) throw new Error(`${url} unavailable.`);
        setValue(pick(await response.json())); setError('');
      } catch (e) { if (!controller.signal.aborted) setError(String(e)); }
    };
    void refresh();
    const timer = setInterval(() => void refresh(), 3000);
    return () => { controller.abort(); clearInterval(timer); };
  }, [url]);
  return [value, error] as const;
}

function Incidents({ passportId }: { passportId: string }) {
  const [rows] = usePolling(`/api/passport/${encodeURIComponent(passportId)}/incidents`,
    v => (v as { incidents: Incident[] }).incidents, [] as Incident[]);
  const shown = rows.filter(r => r.kind !== 'call');
  return <><h4>Runtime incidents</h4>
    <p>{rows.filter(r => r.kind === 'call').length} recorded tool calls.</p>
    {!shown.length ? <p>No denials recorded.</p> : <ul>{shown.map((row, i) => <li key={i} style={{ overflowWrap: 'anywhere' }}>
      <strong>{row.kind}</strong> · {String(row.ts || '')}
      {row.kind === 'gateway_denial' && <> · {String(row.reason)} · suspended {String(row.suspended)} in {Math.round(Number(row.detected_to_suspended_us) / 1000)} ms</>}
      {row.kind === 'cell_cleanup' && <> · cleanup {String(row.cleanup_ms)} ms</>}
      {row.kind === 'warden_advice' && <><br/><span className="tag">Warden advice (advisory only)</span> {String(row.summary)}</>}
      {row.kind === 'warden_advice_failed' && <> · Warden unavailable ({String(row.error_type)}); passport remains {String(row.status_after_advice)}</>}
    </li>)}</ul>}</>;
}

export function Customs() {
  const [entries, error] = usePolling('/api/passport', v => (v as { passports: Entry[] }).passports, [] as Entry[]);
  const [decisions] = usePolling('/api/passport/assessments', v => (v as { assessments: Assessment[] }).assessments, [] as Assessment[]);
  const [selected, setSelected] = useState('');
  const [detail, setDetail] = useState<Detail | null>(null);
  const [detailError, setDetailError] = useState('');
  useEffect(() => {
    setDetail(null);
    if (!selected) return;
    const controller = new AbortController();
    void apiFetch(`/api/passport/${encodeURIComponent(selected)}`, { signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error('Passport detail unavailable.');
      setDetail(await response.json() as Detail); setDetailError('');
    }).catch(e => { if (!controller.signal.aborted) setDetailError(String(e)); });
    return () => controller.abort();
  }, [selected]);
  return <section className="panel" style={{ padding: 24 }}>
    <div className="section-heading"><div><h2>Tool Customs</h2><p>Review tool identity, exact permissions and admission evidence.</p></div><span className="tag">Read only</span></div>
    {(error || detailError) && <p role="alert">{error || detailError}</p>}
    <h3>Customs decisions</h3>
    <p>Verdicts come from deterministic rules over recorded evidence. Coverage is reported separately; model advice is advisory.</p>
    {!decisions.length ? <p>No assessments recorded.</p> : <div style={{ overflowX: 'auto' }}><table style={{ width: '100%', textAlign: 'left' }}>
      <thead><tr><th>Tool</th><th>Kind</th><th>Verdict</th><th>Coverage</th><th>Findings</th><th>Mode / runs</th><th>Draftable</th></tr></thead>
      <tbody>{decisions.map(d => <tr key={d.assessment_id}><td title={d.assessment_id}>{d.tool_id}</td><td>{d.kind}</td>
        <td><strong>{d.verdict}</strong></td><td>{d.coverage}{d.gap_count ? ` (${d.gap_count} gaps)` : ''}</td>
        <td>{d.rule_hits.length ? d.rule_hits.map(h => `${h.rule} (${h.severity})`).join(', ') : 'none'}
          {d.agent_failures.length > 0 && <><br/><small>Examination stopped: {d.agent_failures.join(', ')}</small></>}
          {d.analyst_advice?.summary && <details><summary>Analyst advice (advisory)</summary><p>{d.analyst_advice.summary}</p></details>}
          {d.kind === 'mcp_stdio' && d.mode === 'live_model' && <details><summary>How the 5 agents worked</summary><AgentsPanel assessmentId={d.assessment_id}/></details>}</td>
        <td>{d.mode} · {d.runs}</td><td>{d.eligible_for_draft ? 'Yes (human approval required)' : 'No'}</td></tr>)}</tbody>
    </table></div>}
    <h3 style={{ marginTop: 24 }}>Passports</h3>
    {!entries.length && !error && <p>No passports recorded. Assess and approve a tool through the operator CLI to begin.</p>}
    <div style={{ overflowX: 'auto' }}><table style={{ width: '100%', textAlign: 'left' }}><thead><tr><th>Passport</th><th>Status</th><th>Admission</th><th>Expiry</th></tr></thead>
      <tbody>{entries.map(entry => <tr key={entry.passport_id}><td><button className="text-button" onClick={() => setSelected(entry.passport_id)}>{entry.passport_id}</button></td><td>{entry.status}</td><td>{entry.admission_class === 'real' ? 'Real admission' : 'Synthetic test fixture'}</td><td>{entry.expires_at}</td></tr>)}</tbody></table></div>
    {detail && <div style={{ marginTop: 24 }}><h3>{selected}</h3><p>Stored passport details, not a fresh runtime verification. The gateway verifies validity again on every call.</p>
      <h4>Artifact identity</h4>{Object.entries(detail.subject).map(([key, value]) => <p key={key} style={{ overflowWrap: 'anywhere' }}><strong>{key.replaceAll('_', ' ')}: </strong><code>{value}</code></p>)}
      <h4>Approved tools</h4><ul>{detail.approved_tools.map(t => <li key={t.client + t.name}><code>{t.name}</code> for {t.client}</li>)}</ul>
      <h4>File permissions</h4>{detail.file_grants.length ? <ul>{detail.file_grants.map(g => <li key={g.path}><code>{g.path}</code> · {g.ops.join(', ')}</li>)}</ul> : <p>No workspace files granted.</p>}
      <h4>Network destinations</h4>{detail.egress_grants.length ? <ul>{detail.egress_grants.map(g => <li key={`${g.scheme}:${g.host}:${g.port}`}><code>{g.scheme}://{g.host}:{g.port}</code></li>)}</ul> : <p>No network destinations granted.</p>}
      <Incidents passportId={selected}/>
    </div>}
  </section>;
}
