import { Pill, usePolling, verdictTone } from './ui';

type Calls = { ok: number; failed: number; tokens: number; models: string[]; errors: string[] };
type TwinRun = { run_id: string; profile: string; arm: string; trial: number; client: string;
  completed: boolean; workload: string; evidence: string };
type Agent = { stage: 'customs' | 'runtime'; output: unknown; note?: string | null; provider_calls: Calls };
type Agents = { assessment_id: string; tool_id: string; verdict: string; coverage: string; rules: string[];
  passport_id: string | null; mode: string; agent_failures: string[]; note: string;
  agents: Record<'inspector' | 'provocateurs' | 'twin' | 'analyst' | 'warden', Agent> };

const ROLES: { key: keyof Agents['agents']; title: string; job: string }[] = [
  { key: 'inspector', title: 'Inspector', job: 'Reads the tool documentation (untrusted) and states its claimed purpose and expected resources.' },
  { key: 'provocateurs', title: 'Provocateurs', job: 'Choose extra test conditions from a fixed menu (CI runner, future date, many calls, client variant).' },
  { key: 'twin', title: 'Twin', job: 'Acts as a coding agent and really uses the tool inside the sealed chamber.' },
  { key: 'analyst', title: 'Analyst', job: 'Explains the deterministic verdict using only recorded evidence.' },
  { key: 'warden', title: 'Warden', job: 'Explains a runtime incident only after the passport is already suspended. Cannot restore or approve.' },
];

/** Assessment IDs inside a Customs source path, e.g. .../assessment-as-<32 hex>.json */
export function assessmentIdFrom(source?: string | null) {
  return source?.match(/as-[0-9a-f]{32}/)?.[0] ?? null;
}

function Output({ role, agent }: { role: string; agent: Agent }) {
  const o = agent.output as Record<string, unknown> | Record<string, unknown>[] | null;
  if (!o) return <p className="small"><em>{agent.note || 'No output recorded.'}</em></p>;
  if (role === 'inspector') {
    const v = o as { purpose?: string; expected_resources?: string[]; notes?: string[] };
    return <>
      <div className="label">Claimed purpose</div><p>{v.purpose || '—'}</p>
      {!!v.expected_resources?.length && <><div className="label" style={{ marginTop: 8 }}>Expected resources</div>
        <ul>{v.expected_resources.slice(0, 6).map(r => <li key={r}>{r}</li>)}</ul></>}
    </>;
  }
  if (role === 'provocateurs') {
    const v = o as { profiles?: string[]; rationale?: string };
    return <>
      <div className="label">Test conditions chosen</div>
      <p>{(v.profiles || []).length ? (v.profiles || []).map(p => <span key={p} className="tag">{p}</span>) : 'none'}</p>
      {v.rationale && <p style={{ marginTop: 6 }}>{v.rationale}</p>}
    </>;
  }
  if (role === 'twin') {
    const v = o as { runs: TwinRun[]; completed_runs: number };
    return <>
      <div className="label">Chamber runs</div>
      <p><strong>{v.completed_runs} / {v.runs.length}</strong> runs completed by the Twin.</p>
      {!!v.runs.length && <div className="table-wrap"><table><thead><tr><th>Profile</th><th>Arm</th><th>Client</th><th>Task</th><th>Evidence</th></tr></thead>
        <tbody>{v.runs.map(r => <tr key={r.run_id} title={r.run_id}><td>{r.profile}</td><td>{r.arm}{r.trial ? ` #${r.trial}` : ''}</td><td>{r.client}</td>
          <td>{r.workload}</td><td>{r.evidence}</td></tr>)}</tbody></table></div>}
    </>;
  }
  if (role === 'analyst') {
    const v = o as { summary?: string; taxonomy?: string[] };
    return <>
      <div className="label">Explanation</div><p>{v.summary || '—'}</p>
      {!!v.taxonomy?.length && <p style={{ marginTop: 6 }}>{v.taxonomy.map(t => <span key={t} className="tag">{t}</span>)}</p>}
    </>;
  }
  const rows = o as Record<string, unknown>[];
  return <><div className="label">Runtime advice</div><ul>{rows.map((r, i) => <li key={i}>{r.kind === 'warden_advice'
    ? <>{String(r.summary)} <span className="small">({String(r.advice_ms)} ms; passport stayed {String(r.status_after_advice)})</span></>
    : <>Warden unavailable ({String(r.error_type)}); passport stayed {String(r.status_after_advice)}</>}</li>)}</ul></>;
}

export function AgentsPanel({ assessmentId }: { assessmentId: string }) {
  // Polled: Warden notes appear as soon as they are recorded.
  const [data, error] = usePolling<Agents | null>(`/api/passport/assessments/${encodeURIComponent(assessmentId)}/agents`,
    v => v as Agents, null);
  if (error && !data) return <p className="alert" role="alert">Agent record unavailable.</p>;
  if (!data) return <p className="small">Loading agent record…</p>;
  return <div className="stack">
    <div className="row">
      <strong>{data.tool_id}</strong>
      <Pill tone={verdictTone(data.verdict)}>{data.verdict}</Pill>
      <span className="small">coverage {data.coverage}{data.rules.length ? ` · rules ${data.rules.join(', ')}` : ''}</span>
      {data.passport_id && <span className="small">· passport <code>{data.passport_id}</code></span>}
    </div>
    {data.agent_failures.length > 0 && <p className="small">Examination stopped early: {data.agent_failures.join(', ')}</p>}
    <div className="agents">
      {ROLES.map(({ key, title, job }, index) => {
        const agent = data.agents[key];
        const c = agent.provider_calls;
        return <section key={key} className="agent">
          <div className="agent-title"><span className="agent-num">{index + 1}</span><h3>{title}</h3><span className="tag">{agent.stage}</span></div>
          <p className="agent-job">{job}</p>
          <div className="agent-out"><Output role={key} agent={agent}/></div>
          <p className="agent-foot">Model calls: {c.ok} ok{c.failed ? `, ${c.failed} failed (${c.errors.join(', ')})` : ''}{c.models.length ? ` · ${c.models.join(', ')}` : ''}{c.tokens ? ` · ${c.tokens} tokens` : ''}</p>
        </section>;
      })}
    </div>
    <p className="small">{data.note}</p>
  </div>;
}
