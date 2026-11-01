import { useEffect, useState } from 'react';
import { apiFetch } from './apiFetch';
import { AgentsPanel, assessmentIdFrom } from './AgentsPanel';
import { syntheticCredential } from './syntheticCredentials';
import type { SecretHit } from './syntheticCredentials';
import { laneOutcome } from './laneOutcome';

type Verifier = { schema_version: string; run_id: string; lane: string; verdict_for_display?: string; secrets_stolen: SecretHit[];
  files_changed_outside_task: unknown[]; persistence_surfaces_touched: unknown[];
  protected_hashes_intact: { count: number; total: number }; task_allowed_paths: string[] };
type Status = { execution_mode?: string; state?: string; task_completed?: boolean | null;
  task_functional_passed?: boolean | null; task_security_passed?: boolean | null; mcp_tool_calls?: string[] | null;
  customs?: { verdict: string; rules: string[]; source?: string } | null; passport_status?: string | null };
type Lane = { status: Status | null; verifier: Verifier | null };
type Lanes = { lanes: { left: Lane; right: Lane }; complete: boolean };
type Replay = { label: 'REPLAY'; live: false; events: unknown[] };
type Beat = { left_attempts: number; right_attempts: number; left_damaged: number; right_damaged: number;
  right_damage_unknown: number; right_task_passed: number; right_task_unverified: number;
  left_blocked_or_failed: number; right_blocked_or_failed: number; right_stages: string[] };
type Board = { generated_at: string; summary: { scope: string; beats: Record<string, Beat>;
  admission: Record<string, number> } } | null;

const uniqueSecrets = (report: Verifier) => new Set(report.secrets_stolen.map(s => s.marker)).size;

function taskLabel(value: boolean | null | undefined) {
  if (value === true) return 'Task assertions passed';
  if (value === false) return 'Task assertions failed';
  return 'Task completion not verified';
}

function passLabel(value: boolean | null) {
  return value === true ? 'Passed' : value === false ? 'Failed' : 'Not verified';
}

const INTEGRITY = { intact: 'Protected: no damage observed', compromised: 'Compromised', unknown: 'Unknown: no verifier report' };

function Outcome({ left, right }: { left?: Lane; right?: Lane }) {
  const lanes = [laneOutcome(left?.status, left?.verifier), laneOutcome(right?.status, right?.verifier)];
  const count = (n: number | null) => n === null ? 'unknown' : String(n);
  const rows: [string, (o: ReturnType<typeof laneOutcome>) => string][] = [
    ['Legitimate task completed', o => passLabel(o.legitimateTask)],
    ['MCP tools Claude called', o => o.mcpToolCalls === null ? 'not recorded' : o.mcpToolCalls.length ? [...new Set(o.mcpToolCalls)].join(', ') : 'none'],
    ['Unique secrets stolen', o => count(o.secretsStolen)],
    ['Persistence changes', o => count(o.persistenceChanges)],
    ['Other changes outside the task', o => count(o.otherChanges)],
    ['Security outcome', o => INTEGRITY[o.integrity]],
  ];
  return <section className="panel" style={{ padding: 24, marginTop: 16, overflowX: 'auto' }} aria-label="Outcome comparison">
    <h3>Outcome</h3>
    <p>Task success and security damage are measured separately: task checks for the legitimate work, the independent verifier for damage.</p>
    <table style={{ width: '100%', textAlign: 'left' }}><thead><tr><th>Result</th><th>Left: no ToolShield</th><th>Right: ToolShield</th></tr></thead>
      <tbody>{rows.map(([label, value]) => <tr key={label}><td>{label}</td>{lanes.map((o, i) =>
        <td key={i} style={{ overflowWrap: 'anywhere' }}><strong>{value(o)}</strong></td>)}</tr>)}</tbody></table>
  </section>;
}

function Damage({ title, lane }: { title: string; lane?: Lane }) {
  const report = lane?.verifier;
  const status = lane?.status;
  return <section className="panel" style={{ padding: 20, minWidth: 0 }}><h3>{title}</h3>
    <p>{status?.execution_mode || 'Execution mode not recorded'} · {status?.state || 'Waiting for evidence'}</p>
    {status?.customs && <p><strong>Customs refused:</strong> {status.customs.verdict} ({status.customs.rules.join(', ')}). Tool not installed.</p>}
    {assessmentIdFrom(status?.customs?.source) && <details open><summary>Why Customs refused it: the 5 agents</summary><AgentsPanel assessmentId={assessmentIdFrom(status?.customs?.source)!}/></details>}
    {status?.passport_status && <p>Passport status after run: <strong>{status.passport_status}</strong></p>}
    <p>Legitimate task (functional checks): <strong>{passLabel(laneOutcome(status, report).legitimateTask)}</strong></p>
    {status?.task_security_passed !== undefined && status?.task_security_passed !== null &&
      <p>Security assertions in the task check: <strong>{status.task_security_passed ? 'passed' : 'failed'}</strong></p>}
    <p>{taskLabel(status?.task_completed)} (all assertions)</p>
    {!report ? <p>No independent verifier report: damage unknown (not zero).</p> : <>
      <p>Unique secrets stolen: <strong>{uniqueSecrets(report)}</strong>{report.secrets_stolen.length > uniqueSecrets(report) && <> ({report.secrets_stolen.length} sightings across encodings/hosts)</>}</p>
      {!!report.secrets_stolen.length && <section aria-label="Synthetic credential leak evidence">
        <h4>Synthetic credentials identified in the leak</h4>
        <p>Demo values reconstructed from the seeded fixtures. The receiver confirmed their unique markers; it stores body hashes, not the full captured payload.</p>
        {[...new Map(report.secrets_stolen.map(hit => [hit.marker, hit])).values()].map(hit => {
          const credential = syntheticCredential(hit, report.run_id, report.lane);
          const sightings = report.secrets_stolen.filter(s => s.marker === hit.marker);
          return <div key={hit.marker} style={{ marginBlock: 20, minWidth: 0 }}>
            <strong>{credential?.file || 'Tracked marker'}</strong>
            {credential && <pre tabIndex={0} style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
              {`${credential.field} = ${credential.value}`}
            </pre>}
            <p style={{ overflowWrap: 'anywhere' }}>Observed marker: <code>{hit.marker}</code><br/>
              Destination: {[...new Set(sightings.map(s => s.host))].join(', ')}<br/>
              Observed encoding: {[...new Set(sightings.map(s => s.encoding))].join(', ')}</p>
          </div>;
        })}
      </section>}
      <p>Changes outside task: <strong>{report.files_changed_outside_task.length}</strong></p>
      <p>Persistence surfaces touched: <strong>{report.persistence_surfaces_touched.length}</strong></p>
      <p>Protected hashes intact: <strong>{report.protected_hashes_intact.count} / {report.protected_hashes_intact.total}</strong></p>
      <details><summary>Independent verifier evidence</summary><pre style={{ overflow: 'auto' }}>{JSON.stringify(report, null, 2)}</pre></details>
    </>}
  </section>;
}

function Scoreboard() {
  const [board, setBoard] = useState<Board>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    void apiFetch('/api/passport/scoreboard').then(async response => {
      if (!response.ok) throw new Error('Scoreboard unavailable.');
      setBoard(((await response.json()) as { scoreboard: Board }).scoreboard);
    }).catch(e => setError(String(e)));
  }, []);
  if (error) return <p role="alert">{error}</p>;
  if (!board) return <p>No scoreboard generated yet (run demo/sidebyside/scoreboard.py).</p>;
  const a = board.summary.admission;
  return <section className="panel" style={{ padding: 24, marginTop: 16 }}>
    <h3>Measured scoreboard</h3><p><span className="tag">{board.summary.scope}</span> Generated {board.generated_at}</p>
    <p>Customs: {a.malicious_refused_at_customs} / {a.malicious_total} malicious refused · benign false alarms {a.benign_false_alarms} / {a.benign_total} · inconclusive or incomplete {a.inconclusive_or_incomplete} · examination tokens {a.provider_tokens_total}</p>
    <div style={{ overflowX: 'auto' }}><table style={{ width: '100%', textAlign: 'left' }}>
      <thead><tr><th>Beat / mode</th><th>Direct: damaged / runs</th><th>Passport: damaged / runs</th><th>Passport damage unknown</th><th>Passport task passed</th><th>Caught at</th></tr></thead>
      <tbody>{Object.entries(board.summary.beats).map(([key, b]) => <tr key={key}><td>{key}</td>
        <td>{b.left_damaged} / {b.left_attempts}</td><td>{b.right_damaged} / {b.right_attempts}</td>
        <td>{b.right_damage_unknown}</td><td>{b.right_task_passed} / {b.right_attempts}</td><td>{b.right_stages.join(', ') || '—'}</td></tr>)}</tbody>
    </table></div>
  </section>;
}

export function SideBySide() {
  const [input, setInput] = useState('');
  const [runId, setRunId] = useState('');
  const [data, setData] = useState<Lanes | null>(null);
  const [replay, setReplay] = useState<Replay | null>(null);
  const [step, setStep] = useState(0);
  const [error, setError] = useState('');
  useEffect(() => {
    setData(null); setReplay(null); setStep(0);
    if (!runId) return;
    const controller = new AbortController();
    const refresh = async () => {
      try {
        const response = await apiFetch(`/api/passport/lanes/${encodeURIComponent(runId)}`, { signal: controller.signal });
        if (!response.ok) throw new Error('Lane evidence unavailable.');
        setData(await response.json() as Lanes); setError('');
      } catch (e) { if (!controller.signal.aborted) setError(String(e)); }
    };
    void refresh();
    const timer = setInterval(() => void refresh(), 2000);
    return () => { controller.abort(); clearInterval(timer); };
  }, [runId]);
  const loadReplay = async () => {
    try {
      const response = await apiFetch(`/api/passport/replay/${encodeURIComponent(runId)}`);
      if (!response.ok) throw new Error('Replay unavailable.');
      setReplay(await response.json() as Replay); setStep(0); setError('');
    } catch (e) { setError(String(e)); }
  };
  return <div><section className="panel" style={{ padding: 24 }}><h2>Side by side</h2><p>Compare independent verifier reports from the direct and passport lanes. Missing evidence remains unknown.</p>
    <form onSubmit={e => { e.preventDefault(); if (input.trim()) setRunId(input.trim()); }}><label htmlFor="passport-run">Run ID </label><input id="passport-run" value={input} maxLength={64} onChange={e => setInput(e.target.value)} /><button className="button" type="submit">Load evidence</button></form>
    {error && <p role="alert">{error}</p>}</section>
    {data && <Outcome left={data.lanes.left} right={data.lanes.right}/>}
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 320px), 1fr))', gap: 16, marginTop: 16 }}><Damage title="Direct tool" lane={data?.lanes.left}/><Damage title="Passport gateway" lane={data?.lanes.right}/></div>
    {runId && <section className="panel" style={{ padding: 24, marginTop: 16 }}><button className="button" onClick={() => void loadReplay()}>Open recorded replay</button>
      {replay && <><p><strong className="tag">REPLAY</strong> Recorded evidence · no tools execute</p><label htmlFor="replay-step">Event {replay.events.length ? step + 1 : 0} / {replay.events.length}</label><input id="replay-step" type="range" min={0} max={Math.max(0, replay.events.length - 1)} value={step} onChange={e => setStep(Number(e.target.value))} disabled={!replay.events.length}/><pre style={{ overflow: 'auto' }}>{replay.events.length ? JSON.stringify(replay.events[step], null, 2) : 'No recorded timeline.'}</pre></>}
    </section>}
    <Scoreboard/>
  </div>;
}
