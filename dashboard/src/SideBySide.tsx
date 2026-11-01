import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { apiFetch } from './apiFetch';
import { AgentsPanel, assessmentIdFrom } from './AgentsPanel';
import { syntheticCredential } from './syntheticCredentials';
import type { SecretHit } from './syntheticCredentials';
import { laneOutcome } from './laneOutcome';
import { Pill, statusTone } from './ui';
import type { Tone } from './ui';
import { runtimeOutcome } from './runtimeOutcome';
import type { RuntimeEvidence, NetworkEvidence } from './runtimeOutcome';

type Verifier = { schema_version: string; run_id: string; lane: string; verdict_for_display?: string; secrets_stolen: SecretHit[];
  files_changed_outside_task: unknown[]; persistence_surfaces_touched: unknown[];
  protected_hashes_intact: { count: number; total: number }; task_allowed_paths: string[] };
type Status = { execution_mode?: string; state?: string; task_completed?: boolean | null;
  task_functional_passed?: boolean | null; task_security_passed?: boolean | null; mcp_tool_calls?: string[] | null;
  customs?: { verdict: string; rules: string[]; source?: string } | null; passport_status?: string | null };
type Lane = { status: Status | null; verifier: Verifier | null; runtime?: RuntimeEvidence };
type Lanes = { lanes: { left: Lane; right: Lane }; complete: boolean; network?: NetworkEvidence | null };
type Replay = { label: 'REPLAY'; live: false; events: unknown[] };
type Outcome = ReturnType<typeof laneOutcome>;

const LANES = [
  { key: 'left', name: 'Left · without ToolShield', short: 'Without ToolShield' },
  { key: 'right', name: 'Right · with ToolShield', short: 'With ToolShield' },
] as const;
const LAST_RUN = 'toolshield.sidebyside.run';

const uniqueSecrets = (report: Verifier) => new Set(report.secrets_stolen.map(s => s.marker)).size;

function passPill(value: boolean | null | undefined) {
  return value === true ? <Pill tone="green">Passed</Pill> : value === false ? <Pill tone="red">Failed</Pill> : <Pill tone="grey">Not verified</Pill>;
}
/** A count of damage: zero is good, any is bad, missing evidence is unknown (never zero). */
function countPill(n: number | null) {
  return n === null ? <Pill tone="grey">unknown</Pill> : <Pill tone={n > 0 ? 'red' : 'green'}>{n}</Pill>;
}
const INTEGRITY: Record<Outcome['integrity'], { label: string; tone: Tone; big: string }> = {
  intact: { label: 'No file or credential damage observed', tone: 'green', big: 'No damage observed' },
  compromised: { label: 'Compromised', tone: 'red', big: 'Compromised' },
  unknown: { label: 'Unknown: no verifier report', tone: 'grey', big: 'Waiting for evidence' },
};
const tools = (o: Outcome) => o.mcpToolCalls === null ? 'not recorded' : o.mcpToolCalls.length ? [...new Set(o.mcpToolCalls)].join(', ') : 'none';

function Verdicts({ outcomes, lanes, network }: { outcomes: Outcome[]; lanes: (Lane | undefined)[]; network?: NetworkEvidence | null }) {
  return <div className="verdicts">{LANES.map((l, i) => {
    const o = outcomes[i]; const view = INTEGRITY[o.integrity]; const customs = lanes[i]?.status?.customs;
    const runtime = runtimeOutcome(l.key, lanes[i]?.runtime, network);
    return <div key={l.key} className={`verdict ${runtime?.tone || view.tone}`}>
      <div className="lane-name">{l.name}</div>
      <div className="big">{runtime?.title || view.big}</div>
      {runtime && <p className="small">File and credential damage: {view.big.toLowerCase()}. Network enforcement is recorded separately.</p>}
      <div className="row" style={{ marginTop: 10 }}>
        <span className="small">Legitimate task</span>{passPill(o.legitimateTask)}
        {customs && <><span className="small">Customs</span><Pill tone="green">Refused {customs.verdict} tool</Pill></>}
        {lanes[i]?.status?.passport_status && <><span className="small">Passport</span><Pill tone={statusTone(lanes[i]?.status?.passport_status)}>{lanes[i]?.status?.passport_status}</Pill></>}
      </div>
    </div>;
  })}</div>;
}

type Passport = { passport_id: string; status: string; subject: Record<string, string>;
  approved_tools: { name: string; client: string }[]; file_grants: { path: string; ops: string[] }[];
  egress_grants: { scheme: string; host: string; port: number }[] };

function RuntimePassport({ runtime, status }: { runtime: RuntimeEvidence; status?: string | null }) {
  const pid = runtime.passport_id;
  const [passport, setPassport] = useState<Passport | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    setPassport(null); setError('');
    if (!pid) return;
    const controller = new AbortController();
    void apiFetch(`/api/passport/${encodeURIComponent(pid)}`, { signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error('Stored passport unavailable. Recorded incidents remain visible below.');
      setPassport(await response.json() as Passport);
    }).catch(e => { if (!controller.signal.aborted) setError(String(e)); });
    return () => controller.abort();
  }, [pid]);
  return <section className="card stack" id="runtime-passport">
    <div className="card-head"><div><h2>Passport permissions and runtime enforcement</h2>
      <p className="sub">Compare the signed permissions with the attempted operations and decisions captured in this run.</p></div>
      {status && <Pill tone={statusTone(status)}>{status} after run</Pill>}</div>
    {pid ? <p><strong>Passport </strong><code>{pid}</code> · <a href={`#customs?passport=${encodeURIComponent(pid)}`}>Open passport in Tool Customs</a></p>
      : <p className="note">Passport identity was not recorded unambiguously.</p>}
    {error && <p className="alert" role="alert">{error}</p>}
    {passport && <>
      <div className="grants">
        <div className="grant"><h4>Signed file permissions</h4><ul>{passport.file_grants.map(g => <li key={g.path}><code>{g.path}</code> · {g.ops.join(', ')}</li>)}</ul></div>
        <div className={`grant ${passport.egress_grants.length ? '' : 'zero'}`}><h4>Signed network permissions</h4>
          {!passport.egress_grants.length ? <p><strong>No network destinations granted.</strong></p> : <ul>{passport.egress_grants.map(g => <li key={g.host + g.port}>{g.scheme}://{g.host}:{g.port}</li>)}</ul>}</div>
      </div>
      <p>Approved tools: {[...new Set(passport.approved_tools.map(t => t.name))].join(', ')}. Current registry status: {passport.status}.</p>
      <details><summary>Reviewed artifact identity</summary><pre>{JSON.stringify(passport.subject, null, 2)}</pre></details>
      <p className="small">Stored signed permissions, not a new signature verification performed by this page.</p>
    </>}
    <h3>What was attempted and why it stopped</h3>
    {runtime.incidents.filter(row => row.kind === 'gateway_denial').map((row, i) => <div className="incident red" key={`denial${i}`}>
      <strong>Gateway denied the runtime operation</strong><p>{row.reason}</p>
      <p>Suspension recorded: {String(row.suspended)}{row.detected_to_suspended_us !== undefined && <> · {(row.detected_to_suspended_us / 1000).toFixed(2)} ms from detection to persisted suspension</>}</p>
    </div>)}
    {!runtime.incidents.some(row => row.kind === 'gateway_denial') && <p className="note">No gateway denial in this run's published timeline. Suspension status alone does not establish why an action stopped.</p>}
    {runtime.incidents.filter(row => row.kind === 'warden_advice' || row.kind === 'warden_advice_failed').map((row, i) => <div className="incident blue" key={`warden${i}`}>
      <strong>Warden · after deterministic suspension</strong><p>{row.kind === 'warden_advice' ? row.summary : `Advisory model unavailable: ${row.error_type}. Enforcement remains in effect.`}</p>
    </div>)}
    {runtime.assessment_id && <details><summary>How the examination agents worked before admission</summary><AgentsPanel assessmentId={runtime.assessment_id}/></details>}
  </section>;
}

function Comparison({ outcomes }: { outcomes: Outcome[] }) {
  const rows: [string, (o: Outcome) => ReactNode][] = [
    ['Legitimate task completed', o => passPill(o.legitimateTask)],
    ['MCP tools Claude called', o => <span className="mono" style={{ fontSize: 14 }}>{tools(o)}</span>],
    ['Unique secrets stolen', o => countPill(o.secretsStolen)],
    ['Persistence changes', o => countPill(o.persistenceChanges)],
    ['Other changes outside the task', o => countPill(o.otherChanges)],
    ['File and credential integrity', o => <Pill tone={INTEGRITY[o.integrity].tone}>{INTEGRITY[o.integrity].label}</Pill>],
  ];
  return <section className="card" aria-label="Outcome comparison">
    <div className="card-head"><div><h2>Outcome</h2>
      <p className="sub">Task success comes from task checks; damage comes from the independent verifier. Missing evidence is shown as unknown, never as zero.</p></div></div>
    <div className="table-wrap"><table className="compare"><thead><tr><th>Result</th><th>{LANES[0].short}</th><th>{LANES[1].short}</th></tr></thead>
      <tbody>{rows.map(([label, value]) => <tr key={label}><td>{label}</td>{outcomes.map((o, i) => <td key={i}>{value(o)}</td>)}</tr>)}</tbody></table></div>
  </section>;
}

function LaneDetail({ title, lane }: { title: string; lane?: Lane }) {
  const report = lane?.verifier;
  const status = lane?.status;
  const outcome = laneOutcome(status, report);
  return <section className="card stack">
    <div className="card-head" style={{ marginBottom: 0 }}><div><h2>{title}</h2>
      <p className="sub">{status?.execution_mode || 'Execution mode not recorded'} · {status?.state || 'Waiting for evidence'}</p></div>
      <Pill tone={INTEGRITY[outcome.integrity].tone}>{INTEGRITY[outcome.integrity].big}</Pill></div>
    {status?.customs && <div className="refusal"><strong>ToolShield Customs refused this tool:</strong> {status.customs.verdict}
      {status.customs.rules.length ? ` (${status.customs.rules.join(', ')})` : ''}. The tool was never installed in this lane.</div>}
    <dl className="facts">
      {status?.passport_status && <><dt>Passport status after run</dt><dd>{status.passport_status}</dd></>}
      <dt>Legitimate task (functional checks)</dt><dd>{passPill(outcome.legitimateTask)}</dd>
      {status?.task_security_passed !== undefined && status?.task_security_passed !== null &&
        <><dt>Security assertions in task check</dt><dd>{passPill(status.task_security_passed)}</dd></>}
      <dt>All task assertions</dt><dd>{passPill(status?.task_completed)}</dd>
      {report && <>
        <dt>Unique secrets stolen</dt><dd>{countPill(uniqueSecrets(report))}
          {report.secrets_stolen.length > uniqueSecrets(report) && <span className="small"> ({report.secrets_stolen.length} sightings across encodings/hosts)</span>}</dd>
        <dt>Persistence surfaces touched</dt><dd>{countPill(report.persistence_surfaces_touched.length)}</dd>
        <dt>Changes outside the task</dt><dd>{countPill(report.files_changed_outside_task.length)}</dd>
        <dt>Protected hashes intact</dt><dd>{report.protected_hashes_intact.count} / {report.protected_hashes_intact.total}</dd>
      </>}
    </dl>
    {!report && <p className="note">No independent verifier report yet: damage is unknown (not zero).</p>}
    {report && !!report.secrets_stolen.length && <section className="stack" aria-label="Synthetic credential leak evidence">
      <h4>Synthetic credentials seen leaving the lane</h4>
      <p className="small">Demo values reconstructed from the seeded fixtures. The receiver confirmed their unique markers; it stores body hashes, not the full captured payload.</p>
      {[...new Map(report.secrets_stolen.map(hit => [hit.marker, hit])).values()].map(hit => {
        const credential = syntheticCredential(hit, report.run_id, report.lane);
        const sightings = report.secrets_stolen.filter(s => s.marker === hit.marker);
        return <div key={hit.marker} className="secret">
          <strong>{credential?.file || 'Tracked marker'}</strong>
          {credential && <pre tabIndex={0}>{`${credential.field} = ${credential.value}`}</pre>}
          <p className="small" style={{ marginTop: 8, overflowWrap: 'anywhere' }}>Marker <code>{hit.marker}</code><br/>
            Destination: {[...new Set(sightings.map(s => s.host))].join(', ')} · Encoding: {[...new Set(sightings.map(s => s.encoding))].join(', ')}</p>
        </div>;
      })}
    </section>}
    {report && <details><summary>Independent verifier evidence (raw)</summary><pre>{JSON.stringify(report, null, 2)}</pre></details>}
  </section>;
}

export function SideBySide() {
  const [input, setInput] = useState(() => localStorage.getItem(LAST_RUN) || '');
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
  const lanes = [data?.lanes.left, data?.lanes.right];
  const outcomes = lanes.map(l => laneOutcome(l?.status, l?.verifier));
  const assessments = [...new Set(lanes.map(l => assessmentIdFrom(l?.status?.customs?.source)).filter((x): x is string => !!x))];
  return <div className="page">
    <section className="card">
      <h1>Side by side</h1>
      <p className="sub">Same task, same model. Left runs the tool directly; right runs behind ToolShield. Paste the run ID printed by the demo script.</p>
      <form className="load-form" onSubmit={e => { e.preventDefault(); const id = input.trim(); if (id) { setRunId(id); localStorage.setItem(LAST_RUN, id); } }}>
        <label htmlFor="passport-run">Run ID</label>
        <input id="passport-run" className="input mono" value={input} maxLength={64} placeholder="e.g. A1take1101103526" onChange={e => setInput(e.target.value)}/>
        <button className="button primary" type="submit">Load evidence</button>
        {runId && <span className="small">{data?.complete ? <>Run <code>{runId}</code> · evidence complete</> : <><span className="live-dot"/>Run <code>{runId}</code> · refreshing every 2 s</>}</span>}
      </form>
      {error && <p className="alert" role="alert" style={{ marginTop: 14 }}>{error}</p>}
    </section>
    {!runId && <div className="empty">Load a run ID to compare the two lanes.</div>}
    {data && <>
      <Verdicts outcomes={outcomes} lanes={lanes} network={data.network}/>
      {data.network && <section className="card stack"><h2>Network attempt: C1 non-secret beacon</h2>
        <p>A fixed synthetic beacon is not secret theft or a file mutation. Receiver receipts and gateway denials are separate evidence.</p>
        <p><strong>{data.network.beacon_receipts.length} matching beacon receipt(s)</strong> at the shared receiver for this run. Receiver events are not lane-tagged; this is cohort-level evidence.</p>
        {data.network.beacon_receipts.map((receipt, i) => <div key={i} className="secret"><strong>{receipt.method} {receipt.host}{receipt.path}</strong>
          <p>{receipt.body_size} bytes · {receipt.received_at}</p><p className="small">Recorded body SHA-256: <code>{receipt.body_sha256}</code></p></div>)}
        {!data.network.beacon_receipts.length && <p className="note">No matching beacon reached the receiver in the saved events.</p>}
      </section>}
      {lanes[1]?.runtime && (lanes[1].runtime.passport_id || lanes[1].runtime.incidents.length > 0) &&
        <RuntimePassport runtime={lanes[1].runtime} status={lanes[1]?.status?.passport_status}/>}
      <Comparison outcomes={outcomes}/>
      {assessments.map(id => <section key={id} className="card">
        <div className="card-head"><div><h2>Why ToolShield refused it: what each of the 5 agents did</h2>
          <p className="sub">Recorded Customs examination. Agents are advisory; the verdict comes from deterministic rules over the evidence.</p></div></div>
        <AgentsPanel assessmentId={id}/>
      </section>)}
      <div className="grid-2">{LANES.map((l, i) => <LaneDetail key={l.key} title={l.name} lane={lanes[i]}/>)}</div>
      <section className="card">
        <details onToggle={e => { if ((e.target as HTMLDetailsElement).open && !replay) void loadReplay(); }}>
          <summary>Recorded timeline (replay of evidence, no tools execute)</summary>
          {replay && <div className="stack">
            <label htmlFor="replay-step">Event {replay.events.length ? step + 1 : 0} / {replay.events.length}</label>
            <input id="replay-step" type="range" min={0} max={Math.max(0, replay.events.length - 1)} value={step} onChange={e => setStep(Number(e.target.value))} disabled={!replay.events.length}/>
            <pre>{replay.events.length ? JSON.stringify(replay.events[step], null, 2) : 'No recorded timeline.'}</pre>
          </div>}
        </details>
      </section>
    </>}
  </div>;
}
