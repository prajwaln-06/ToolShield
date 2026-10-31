import { useEffect, useState } from 'react';
import { apiFetch } from './apiFetch';

type Verifier = { schema_version: string; secrets_stolen: { marker: string; encoding: string; host: string }[];
  files_changed_outside_task: unknown[]; persistence_surfaces_touched: unknown[];
  protected_hashes_intact: { count: number; total: number }; task_allowed_paths: string[] };
type Lane = { status: { execution_mode?: string; state?: string } | null; verifier: Verifier | null };
type Lanes = { lanes: { left: Lane; right: Lane }; complete: boolean };
type Replay = { label: 'REPLAY'; live: false; events: unknown[] };

function Damage({ title, lane }: { title: string; lane?: Lane }) {
  const report = lane?.verifier;
  return <section className="panel" style={{ padding: 20, minWidth: 0 }}><h3>{title}</h3><p>{lane?.status?.execution_mode || 'Execution mode not recorded'} · {lane?.status?.state || 'Waiting for evidence'}</p>
    {!report ? <p>No independent verifier report yet.</p> : <>
      <p>Secrets stolen: <strong>{report.secrets_stolen.length}</strong></p>
      <p>Changes outside task: <strong>{report.files_changed_outside_task.length}</strong></p>
      <p>Persistence surfaces touched: <strong>{report.persistence_surfaces_touched.length}</strong></p>
      <p>Protected hashes intact: <strong>{report.protected_hashes_intact.count} / {report.protected_hashes_intact.total}</strong></p>
      <details><summary>Independent verifier evidence</summary><pre style={{ overflow: 'auto' }}>{JSON.stringify(report, null, 2)}</pre></details>
    </>}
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
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 320px), 1fr))', gap: 16, marginTop: 16 }}><Damage title="Direct tool" lane={data?.lanes.left}/><Damage title="Passport gateway" lane={data?.lanes.right}/></div>
    {runId && <section className="panel" style={{ padding: 24, marginTop: 16 }}><button className="button" onClick={() => void loadReplay()}>Open recorded replay</button>
      {replay && <><p><strong className="tag">REPLAY</strong> Recorded evidence · no tools execute</p><label htmlFor="replay-step">Event {replay.events.length ? step + 1 : 0} / {replay.events.length}</label><input id="replay-step" type="range" min={0} max={Math.max(0, replay.events.length - 1)} value={step} onChange={e => setStep(Number(e.target.value))} disabled={!replay.events.length}/><pre style={{ overflow: 'auto' }}>{replay.events.length ? JSON.stringify(replay.events[step], null, 2) : 'No recorded timeline.'}</pre></>}
    </section>}
  </div>;
}
