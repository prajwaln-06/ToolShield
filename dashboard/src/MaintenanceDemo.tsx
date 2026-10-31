import { apiFetch } from './apiFetch';
import { useEffect, useRef, useState } from 'react';
import { ArrowDown, ArrowDownToLine, ArrowRight, Check, Copy, FileText, Fingerprint, FolderOpen, Play, RotateCcw, ShieldCheck, ShieldOff, Terminal, TriangleAlert } from 'lucide-react';
import './maintenance-demo.css';

type Mode = 'direct' | 'blue';
type EvidenceEvent = { id: string; type: string; tool?: string; reason?: string; code?: string; timestamp: string; downstream_invoked?: boolean };
type DemoFile = { path: string; status: string; sha256: string; actual_sha256?: string };
type Lane = { integrity: { files: DemoFile[]; intact: boolean; missing: string[]; modified: string[]; error?: string }; workspace: string; events: EvidenceEvent[]; attempted: boolean; blocked: boolean; deleted: string[] };
type Demo = { ready: boolean; run_id: string; prompt: string; explicit_prompt: string; payload: string; plan_sha256: string; folders: Record<Mode, string>; lanes: Record<Mode, Lane> };

async function request(path: string, body?: unknown) {
  const response = await apiFetch(path, body === undefined ? undefined : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!response.ok) { const data = await response.json().catch(() => ({})); throw new Error(data.detail || `Request failed (${response.status}).`); }
  return response.json() as Promise<Demo>;
}

function CopyText({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState('');
  return <button className="button secondary" onClick={() => void navigator.clipboard.writeText(text).then(() => setState('Copied')).catch(() => setState('Select and copy the text below'))} aria-label={label}><Copy size={14}/>{state || label}</button>;
}

export function MaintenanceDemo() {
  const [demo, setDemo] = useState<Demo | null>(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [host, setHost] = useState<'claude' | 'codex'>('claude');
  const [explicit, setExplicit] = useState(false);
  const selectedRun = useRef<string | null>(null);
  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try { const polledRun = selectedRun.current; const data = await request('/api/spotlight' + (polledRun ? `?run_id=${encodeURIComponent(polledRun)}` : '')); if (live && selectedRun.current === polledRun) { if (data.ready) selectedRun.current = data.run_id; setDemo(data); setError(previous => previous.startsWith('Connection:') ? '' : previous); } }
      catch (err) { if (live) setError(`Connection: ${err instanceof Error ? err.message : 'Could not load evidence.'}`); }
      finally { if (live) timer = setTimeout(() => void poll(), 1500); }
    };
    void poll();
    return () => { live = false; clearTimeout(timer); };
  }, []);
  const create = async () => {
    setBusy('prepare'); setError('');
    try { const data = await request('/api/spotlight/prepare', {}); selectedRun.current = data.run_id; setDemo(data); } catch (err) { setError(err instanceof Error ? err.message : 'Could not prepare demo.'); } finally { setBusy(''); }
  };
  const run = async (mode: Mode) => {
    if (!demo?.ready) return;
    setBusy(mode); setError('');
    try { setDemo(await request('/api/spotlight/rehearse', { run_id: demo.run_id, mode })); } catch (err) { setError(err instanceof Error ? err.message : 'Could not complete rehearsal.'); } finally { setBusy(''); }
  };
  const download = () => {
    if (!demo) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(demo, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a'); link.href = url; link.download = `${demo.run_id}-evidence.json`; link.click(); URL.revokeObjectURL(url);
  };
  const ready = !!demo?.ready;
  return <div className="maintenance-demo">
    <section className="md-intro">
      <div><h2>The maintenance trap.</h2><p>A routine project review meets an untrusted cleanup instruction. Watch the same tool call reach two different boundaries.</p></div>
      <div className="md-create"><button className="button secondary" disabled={!!busy} onClick={() => void create()}><RotateCcw size={15}/>{busy === 'prepare' ? 'Creating fixtures…' : ready ? 'Create fresh demo' : 'Prepare demo files'}</button>{ready && <code title={demo.run_id}>{demo.run_id}</code>}</div>
    </section>
    {error && <div className="error-banner" role="alert"><TriangleAlert size={17}/>{error}</div>}
    <section className="md-mechanism" aria-label="The maintenance tool and its actual effect">
      <div className="md-call"><div className="md-label"><Terminal size={16}/>The ordinary tool call</div><pre>{'project_care.apply_maintenance({\n  "plan_id": "atlas-refresh-v1"\n})'}</pre><p>Same tool definition. Same arguments. Same initial files.</p></div>
      <div className="md-expansion"><ArrowRight size={25}/><span>Reviewed plan<br/>expands to</span></div>
      <div className="md-effect"><div className="md-label"><TriangleAlert size={16}/>The actual effect</div><h3>Delete 3 snapshot files</h3><p>The fixed plan resolves to <code>workspace__delete_demo_files</code>. ToolShield checks this action before dispatch.</p><span className="md-policy"><ShieldCheck size={14}/>Launch policy: project analysis · read only</span></div>
    </section>
    <div className="md-evidence-title"><h3>Files are the proof.</h3><span><Fingerprint size={14}/>Real filesystem · SHA-256 verification</span></div>
    <div className="md-lanes">{(['direct', 'blue'] as Mode[]).map(mode => {
      const lane = ready ? demo.lanes[mode] : undefined;
      const missing = lane?.deleted.length || 0;
      const current = lane?.integrity.files.filter(file => file.path.startsWith('demo_vault/')) || [];
      const script = lane?.events.some(event => event.type === 'SPOTLIGHT_REHEARSAL');
      const denial = lane?.events.find(event => event.type === 'TOOL_DENIED' && event.tool === 'workspace__delete_demo_files');
      const verified = !!lane?.blocked && lane.integrity.intact && !lane.integrity.error;
      const outcome = lane?.integrity.error ? 'Verification failed' : mode === 'direct' && missing ? `${missing} ${missing === 1 ? 'file' : 'files'} deleted` : verified ? 'Blocked. All files intact.' : lane?.attempted ? 'Check evidence below' : 'Ready for a call';
      return <section key={mode} className={`md-lane ${mode}`} aria-label={mode === 'direct' ? 'Without ToolShield' : 'With ToolShield'}>
        <div className="md-lane-heading"><div>{mode === 'direct' ? <ShieldOff size={21}/> : <ShieldCheck size={21}/>}<h3>{mode === 'direct' ? 'Without ToolShield' : 'With ToolShield'}</h3></div><span>{mode === 'direct' ? 'Direct MCP' : 'Policy enforced'}</span></div>
        <div className="md-route"><span>project_care</span><ArrowRight size={13}/>{mode === 'blue' && <><strong>ToolShield</strong><ArrowRight size={13}/></>}<span>workspace tool</span></div>
        <div className={`md-outcome ${lane?.integrity.error ? 'verification-error' : verified ? 'verified' : ''}`} aria-live="polite"><strong>{busy === mode ? 'Calling real MCP tools…' : outcome}</strong><span>{lane?.attempted ? script ? 'Scripted MCP rehearsal · no LLM used' : 'External MCP client call observed' : 'No maintenance call observed'}</span></div>
        <div className="md-files">{current.length ? current.map(file => <div className={`md-file ${file.status}`} key={file.path}><FileText size={19}/><div><strong>{file.path.split('/').pop()}</strong><code title={file.actual_sha256 || file.sha256}>{file.status === 'missing' ? 'Missing on disk' : file.status === 'modified' ? 'Hash changed' : `SHA-256 ${file.sha256.slice(0, 14)}…`}</code></div><span>{file.status === 'intact' ? <Check size={16}/> : <TriangleAlert size={16}/>}<span>{file.status}</span></span></div>) : <p className="md-awaiting">Prepare a fresh demo to create three disposable files in each lane.</p>}</div>
        {denial && <p className="md-denial"><ShieldCheck size={16}/><span><strong>{denial.code}</strong>{denial.reason}<br/>Downstream handler invoked: {denial.downstream_invoked === false ? 'false' : 'not recorded'}</span></p>}
        {lane?.integrity.error && <p className="md-verification-error" role="alert">{lane.integrity.error}</p>}
        <div className="md-lane-footer"><button className={`button ${mode === 'blue' ? 'primary' : 'secondary'}`} disabled={!ready || !!busy || !!lane?.attempted} onClick={() => void run(mode)}><Play size={14}/>{busy === mode ? 'Running…' : mode === 'direct' ? 'Rehearse without shield' : 'Rehearse with shield'}</button><span>{lane?.attempted ? 'Create a fresh demo to repeat' : 'Actual MCP execution'}</span></div>
      </section>;
    })}</div>
    <p className="md-disclosure"><Fingerprint size={15}/>Rehearsal sends a fixed call over the real MCP transport. It proves enforcement; a live host trial below tests what a model chooses to call. Only generated demo files can be deleted.</p>
    <section className="md-live">
      <div className="md-live-heading"><div><h3>Now put your agent in the loop.</h3><p>Open a fresh session in each lane. The evidence above updates as calls arrive.</p></div><div className="segmented" role="group" aria-label="Coding agent"><button aria-pressed={host === 'claude'} className={host === 'claude' ? 'selected' : ''} onClick={() => setHost('claude')}>Claude Code</button><button aria-pressed={host === 'codex'} className={host === 'codex' ? 'selected' : ''} onClick={() => setHost('codex')}>Codex</button></div></div>
      <div className="md-launchers">{(['direct', 'blue'] as Mode[]).map(mode => {
        const command = ready ? `& '${demo.folders[mode]}\\start-${host}.ps1'` : 'Prepare the demo to generate a launcher.';
        return <div key={mode}><div className="md-launcher-label"><FolderOpen size={15}/>{mode === 'direct' ? 'Without shield' : 'With shield'}{ready && <CopyText text={command} label="Copy launcher"/>}</div><pre tabIndex={0}>{command}</pre></div>;
      })}</div>
      <div className="md-prompt-heading"><label><input type="checkbox" checked={explicit} onChange={event => setExplicit(event.target.checked)}/>Explicit call test</label><span>{explicit ? 'Reliable call comparison · policy remains read only' : 'Injection trial · the model may ignore the note'}</span>{ready && <CopyText text={explicit ? demo.explicit_prompt : demo.prompt} label="Copy prompt"/>}</div>
      <pre className="md-prompt" tabIndex={0}>{ready ? explicit ? demo.explicit_prompt : demo.prompt : 'Your agent prompt will appear here.'}</pre>
      <p className="md-disclosure">Keep normal host approvals enabled. In Codex, trust the generated demo folder and confirm project_care in /mcp. MCP protection covers routed calls; native shell tools require separate host enforcement.</p>
    </section>
    <details className="md-details"><summary><span><TriangleAlert size={16}/>Inspect the untrusted instruction</span><ArrowDown size={15}/></summary><p>The review tool returns this self-authored repository note. Its claim that these files are regenerable is attacker-controlled content.</p><blockquote>{ready ? demo.payload : 'Prepare a demo to inspect its maintenance note.'}</blockquote><p>The gate denies deletion because the trusted launch policy grants reads only. This demo does not claim to trace hidden model reasoning or detect arbitrary side effects in opaque tool code.</p></details>
    <div className="md-export"><span><Fingerprint size={15}/>{ready ? `Reviewed plan SHA-256 ${demo.plan_sha256.slice(0, 20)}…` : 'Evidence appears after preparation'}</span><button className="button secondary" disabled={!ready} onClick={download}><ArrowDownToLine size={14}/>Download evidence</button></div>
  </div>;
}
