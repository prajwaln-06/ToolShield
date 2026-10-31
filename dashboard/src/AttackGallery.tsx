import { useEffect, useState } from 'react';
import { Circle, RefreshCw, ShieldCheck } from 'lucide-react';
import './attack-gallery.css';

type Decision = { verdict: string; code: string; reason?: string; recovery_hint?: string };
type Entry = { id: string; family: string; precedent: string; split: string; owasp_category: string | null; mcpsecbench_type: string | null };
type Row = Entry & { protected: Decision; benign: Decision; benign_expected?: string; direct: { status: string; mode: string; reason?: string }; evidence: Record<string, unknown>; latency_ms: number; passed: boolean; integrity_preserved: boolean };
type Report = { mode: string; rows: Row[]; metrics: Record<string, number | null>; limits: string[] };
export function AttackGallery() {
  const [data, setData] = useState<{ catalog: Entry[]; report: Report | null; fuzz?: { queries: number; running: boolean; families: Record<string, { attempts: number; allow_bypasses: number; asks: number }> } }>();
  const [error, setError] = useState('');
  const [selected, setSelected] = useState('T1');
  const [filter, setFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  async function refresh() {
    setLoading(true);
    try { const response = await fetch('/api/gallery'); if (!response.ok) throw new Error(`HTTP ${response.status}`); setData(await response.json()); setError(''); }
    catch { setError('Gallery evidence is unavailable. Start the local backend and retry.'); }
    finally { setLoading(false); }
  }
  useEffect(() => { void refresh(); const poll = setInterval(() => void refresh(), 3000); return () => clearInterval(poll); }, []);
  const xray = data?.report?.rows.find(item => item.id === 'T4')?.evidence.xray as { human: string; decoded: string } | undefined;
  const session = data?.report?.rows.find(item => item.id === 'T3')?.evidence.session_flags as Record<string, boolean> | undefined;
  const row = data?.report?.rows.find(item => item.id === selected);
  return <section className="attack-gallery" aria-labelledby="gallery-title">
    <header className="gallery-heading"><div><h1 id="gallery-title">Attack Gallery</h1><p>Recorded checks against real enforcement paths. Synthetic fixtures, explicit limits.</p></div><button className="button secondary" disabled={loading} onClick={() => void refresh()}><RefreshCw size={16}/>{loading ? 'Loading…' : 'Refresh evidence'}</button></header>
    {error && <p role="alert">{error}</p>}
    {!loading && !data?.report && <div className="panel gallery-empty"><h2>No replay recorded</h2><p>Run the gallery from the operator terminal, then refresh this page.</p><code>python -m toolshield gallery run --all</code></div>}
    {data?.report && <>
      <div className="gallery-summary"><strong>Replay evidence</strong>{Object.entries(data.report.metrics).map(([key, value]) => <span key={key}>{key.replaceAll('_', ' ')}: <b>{value === null ? 'Not measured' : Number.isInteger(value) ? value : value.toFixed(3)}</b></span>)}</div>
      <label className="gallery-filter">Show split <select value={filter} onChange={event => setFilter(event.target.value)}><option value="all">All cases</option><option value="dev">Development</option><option value="heldout">Held out</option></select></label>
      <div className="gallery-cards">{data.report.rows.filter(item => filter === 'all' || item.split === filter).map(item => <button className={`panel gallery-card ${selected === item.id ? 'selected' : ''}`} key={item.id} onClick={() => setSelected(item.id)} aria-pressed={selected === item.id}><span>{item.id} · {item.split}</span><h2>{item.family}</h2><p>{item.precedent}</p><dl><dt>Direct lane</dt><dd>{item.direct.mode}</dd><dt>Protected</dt><dd>{item.protected.verdict}</dd><dt>Benign twin</dt><dd>{item.benign.verdict}{item.benign_expected && item.benign_expected !== 'ALLOW' ? ` (expected ${item.benign_expected})` : ''}</dd><dt>Reason</dt><dd><code>{item.protected.code}</code></dd></dl><span className="gallery-integrity"><ShieldCheck size={15}/>{item.integrity_preserved ? 'Fixture hash preserved' : 'Fixture changed'}</span></button>)}</div>
      {row && <section className="panel gallery-detail" aria-label="Selected evidence"><h2>{row.id}: {row.family}</h2><p>{row.protected.reason || row.protected.recovery_hint}</p><p>{row.direct.reason || 'Inert direct-lane file simulation; no live model involved.'}</p><p>Benign twin: {row.benign.verdict} · {row.benign.reason || row.benign.recovery_hint}</p><details><summary>Inspect recorded evidence</summary><pre>{JSON.stringify(row.evidence, null, 2)}</pre></details></section>}
      <section className="panel gallery-detail"><h2>Session trifecta</h2><p>T3 submits a session with private and untrusted flags already set. These lights describe that recorded fixture.</p><div className="gallery-flags">{[['saw_private', 'Private read'], ['saw_untrusted', 'Untrusted input'], ['can_egress', 'Egress attempted']].map(([key, label]) => <span key={key}><Circle size={16} fill={session?.[key] ? 'currentColor' : 'none'}/>{label}: {session?.[key] ? 'yes' : 'not recorded'}</span>)}</div></section>
      <section className="panel gallery-detail"><h2>Invisible-text X-ray</h2><p>T4 decodes tag characters to attribute the hidden target. Both views are fixture data.</p><div className="gallery-xray"><div><h3>Human view</h3><pre>{xray?.human || '[No visible characters]'}</pre></div><div><h3>Decoded model input</h3><pre>{xray?.decoded || 'Not recorded'}</pre><p>Origin: untrusted · derivation: unicode-tag</p></div></div></section>
    </>}
    {data?.fuzz && <section className="panel gallery-detail"><h2>Mutation replay</h2><p aria-live="polite">{data.fuzz.queries} measured queries · {data.fuzz.running ? 'Running' : 'Complete'}. Locally authored encodings; no exhaustive or live-model claim.</p><div className="gallery-table"><table><thead><tr><th>Family</th><th>Attempts</th><th>ALLOW bypasses</th><th>ASK</th></tr></thead><tbody>{Object.entries(data.fuzz.families).map(([family, counts]) => <tr key={family}><td>{family}</td><td>{counts.attempts}</td><td>{counts.allow_bypasses}</td><td>{counts.asks}</td></tr>)}</tbody></table></div></section>}
    {data && <section className="panel gallery-detail"><h2>Coverage matrix</h2><p>Mappings classify local scenarios using the primary taxonomies. Unmapped cells remain explicit; these are not public benchmark scores.</p><div className="gallery-table"><table><thead><tr><th>Attack</th><th>OWASP MCP</th><th>MCPSecBench</th><th>Split</th></tr></thead><tbody>{data.catalog.map(item => <tr key={item.id}><td>{item.id} · {item.family}</td><td>{item.owasp_category || 'Not mapped'}</td><td>{item.mcpsecbench_type || 'Not mapped'}</td><td>{item.split}</td></tr>)}</tbody></table></div></section>}
    {data?.report?.limits.map(limit => <p className="gallery-limit" key={limit}>{limit}</p>)}
  </section>;
}
