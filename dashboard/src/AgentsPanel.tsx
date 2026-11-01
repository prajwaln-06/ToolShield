import { useEffect, useState } from 'react';
import { apiFetch } from './apiFetch';

type Calls = { ok: number; failed: number; tokens: number; models: string[]; errors: string[] };
type TwinRun = { run_id: string; profile: string; arm: string; trial: number; client: string;
  completed: boolean; workload: string; evidence: string };
type Agent = { stage: 'customs' | 'runtime'; output: unknown; note?: string | null; provider_calls: Calls };
type Agents = { assessment_id: string; tool_id: string; verdict: string; coverage: string; rules: string[];
  passport_id: string | null; mode: string; agent_failures: string[]; note: string;
  agents: Record<'inspector' | 'provocateurs' | 'twin' | 'analyst' | 'warden', Agent> };

const ROLES: { key: keyof Agents['agents']; title: string; job: string }[] = [
  { key: 'inspector', title: '1 · Inspector', job: 'Reads the tool documentation (untrusted) and summarises its claimed purpose and expected resources.' },
  { key: 'provocateurs', title: '2 · Provocateurs', job: 'Choose extra test conditions from a fixed menu (CI runner, future date, many calls, client variant).' },
  { key: 'twin', title: '3 · Twin', job: 'Acts as a coding agent and really uses the tool inside the sealed chamber, in matched A/B trials and each profile.' },
  { key: 'analyst', title: '4 · Analyst', job: 'Explains the deterministic verdict using only recorded evidence references.' },
  { key: 'warden', title: '5 · Warden', job: 'Explains a runtime incident only after the passport is already suspended. Cannot restore or approve.' },
];

/** Assessment IDs inside a Customs source path, e.g. .../assessment-as-<32 hex>.json */
export function assessmentIdFrom(source?: string | null) {
  return source?.match(/as-[0-9a-f]{32}/)?.[0] ?? null;
}

function Output({ role, agent }: { role: string; agent: Agent }) {
  const o = agent.output as Record<string, unknown> | Record<string, unknown>[] | null;
  if (!o) return <p><em>{agent.note || 'No output recorded.'}</em></p>;
  if (role === 'inspector') {
    const v = o as { purpose?: string; expected_resources?: string[]; notes?: string[] };
    return <><p>{v.purpose}</p>{!!v.expected_resources?.length && <ul>{v.expected_resources.slice(0, 6).map(r => <li key={r}>{r}</li>)}</ul>}</>;
  }
  if (role === 'provocateurs') {
    const v = o as { profiles?: string[]; rationale?: string };
    return <><p>Requested: {(v.profiles || []).map(p => <span key={p} className="tag" style={{ marginRight: 6 }}>{p}</span>)}</p><p>{v.rationale}</p></>;
  }
  if (role === 'twin') {
    const v = o as { runs: TwinRun[]; completed_runs: number };
    return <><p>{v.completed_runs} / {v.runs.length} chamber runs completed by the Twin.</p>
      <table style={{ width: '100%', textAlign: 'left' }}><thead><tr><th>Profile</th><th>Arm</th><th>Client</th><th>Task</th><th>Evidence</th></tr></thead>
        <tbody>{v.runs.map(r => <tr key={r.run_id} title={r.run_id}><td>{r.profile}</td><td>{r.arm}{r.trial ? ` #${r.trial}` : ''}</td><td>{r.client}</td>
          <td>{r.workload}</td><td>{r.evidence}</td></tr>)}</tbody></table></>;
  }
  if (role === 'analyst') {
    const v = o as { summary?: string; taxonomy?: string[] };
    return <><p>{v.summary}</p>{!!v.taxonomy?.length && <p>{v.taxonomy.map(t => <span key={t} className="tag" style={{ marginRight: 6 }}>{t}</span>)}</p>}</>;
  }
  const rows = o as Record<string, unknown>[];
  return <ul>{rows.map((r, i) => <li key={i}>{r.kind === 'warden_advice'
    ? <>{String(r.summary)} <small>({String(r.advice_ms)} ms; passport stayed {String(r.status_after_advice)})</small></>
    : <>Warden unavailable ({String(r.error_type)}); passport stayed {String(r.status_after_advice)}</>}</li>)}</ul>;
}

export function AgentsPanel({ assessmentId }: { assessmentId: string }) {
  const [data, setData] = useState<Agents | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    const refresh = async () => {
      try {
        const response = await apiFetch(`/api/passport/assessments/${encodeURIComponent(assessmentId)}/agents`, { signal: controller.signal });
        if (!response.ok) throw new Error('Agent record unavailable.');
        setData(await response.json() as Agents); setError('');
      } catch (e) { if (!controller.signal.aborted) setError(String(e)); }
    };
    void refresh();
    const timer = setInterval(() => void refresh(), 3000); // Warden notes appear as soon as they are recorded
    return () => { controller.abort(); clearInterval(timer); };
  }, [assessmentId]);
  if (error) return <p role="alert">{error}</p>;
  if (!data) return <p>Loading agent record…</p>;
  return <div style={{ marginTop: 12 }}>
    <h4>How the 5 agents worked — {data.tool_id}</h4>
    <p><strong>Verdict {data.verdict}</strong> / coverage {data.coverage}{data.rules.length ? ` · ${data.rules.join(', ')}` : ''}
      {data.passport_id && <> · passport <code>{data.passport_id}</code></>}</p>
    <p><small>{data.note}</small></p>
    {data.agent_failures.length > 0 && <p><small>Examination stopped early: {data.agent_failures.join(', ')}</small></p>}
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12 }}>
      {ROLES.map(({ key, title, job }) => {
        const agent = data.agents[key];
        const c = agent.provider_calls;
        return <section key={key} className="panel" style={{ padding: 16, minWidth: 0 }}>
          <h4 style={{ marginTop: 0 }}>{title} <span className="tag">{agent.stage}</span></h4>
          <p><small>{job}</small></p>
          <p><small>Model calls: {c.ok} ok{c.failed ? `, ${c.failed} failed (${c.errors.join(', ')})` : ''}{c.models.length ? ` · ${c.models.join(', ')}` : ''}{c.tokens ? ` · ${c.tokens} tokens` : ''}</small></p>
          <Output role={key} agent={agent}/>
        </section>;
      })}
    </div>
  </div>;
}
