import { useEffect, useState } from 'react';
import { apiFetch } from './apiFetch';

type Entry = { passport_id: string; status: string; admission_class: string; expires_at: string; reason: string };
type Detail = { subject: Record<string, string>; file_grants: { path: string; ops: string[] }[];
  egress_grants: { scheme: string; host: string; port: number }[]; runtime_verified: boolean };

export function Customs() {
  const [entries, setEntries] = useState<Entry[]>([]);
  const [selected, setSelected] = useState('');
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    const refresh = async () => {
      try {
        const response = await apiFetch('/api/passport', { signal: controller.signal });
        if (!response.ok) throw new Error('Passport registry unavailable.');
        const value = await response.json() as { passports: Entry[] };
        setEntries(value.passports); setError('');
      } catch (e) { if (!controller.signal.aborted) setError(String(e)); }
    };
    void refresh();
    const timer = setInterval(() => void refresh(), 3000);
    return () => { controller.abort(); clearInterval(timer); };
  }, []);
  useEffect(() => {
    setDetail(null);
    if (!selected) return;
    const controller = new AbortController();
    void apiFetch(`/api/passport/${encodeURIComponent(selected)}`, { signal: controller.signal }).then(async response => {
      if (!response.ok) throw new Error('Passport detail unavailable.');
      setDetail(await response.json() as Detail);
    }).catch(e => { if (!controller.signal.aborted) setError(String(e)); });
    return () => controller.abort();
  }, [selected]);
  return <section className="panel" style={{ padding: 24 }}>
    <div className="section-heading"><div><h2>Tool Customs</h2><p>Review tool identity, exact permissions and admission evidence.</p></div><span className="tag">Read only</span></div>
    {error && <p role="alert">{error}</p>}
    {!entries.length && !error && <p>No passports recorded. Assess and approve a tool through the operator CLI to begin.</p>}
    <div style={{ overflowX: 'auto' }}><table style={{ width: '100%', textAlign: 'left' }}><thead><tr><th>Passport</th><th>Status</th><th>Admission</th><th>Expiry</th></tr></thead>
      <tbody>{entries.map(entry => <tr key={entry.passport_id}><td><button className="text-button" onClick={() => setSelected(entry.passport_id)}>{entry.passport_id}</button></td><td>{entry.status}</td><td>{entry.admission_class === 'real' ? 'Real admission' : 'Synthetic test fixture'}</td><td>{entry.expires_at}</td></tr>)}</tbody></table></div>
    {detail && <div style={{ marginTop: 24 }}><h3>{selected}</h3><p>Stored passport details. The gateway verifies validity again on every call.</p>
      <h4>Artifact identity</h4>{Object.entries(detail.subject).map(([key, value]) => <p key={key} style={{ overflowWrap: 'anywhere' }}><strong>{key.replaceAll('_', ' ')}: </strong><code>{value}</code></p>)}
      <h4>File permissions</h4>{detail.file_grants.length ? <ul>{detail.file_grants.map(g => <li key={g.path}><code>{g.path}</code> · {g.ops.join(', ')}</li>)}</ul> : <p>No workspace files granted.</p>}
      <h4>Network destinations</h4>{detail.egress_grants.length ? <ul>{detail.egress_grants.map(g => <li key={`${g.scheme}:${g.host}:${g.port}`}><code>{g.scheme}://{g.host}:{g.port}</code></li>)}</ul> : <p>No network destinations granted.</p>}
    </div>}
  </section>;
}
