import { apiFetch } from './apiFetch';
import { useCallback, useEffect, useRef, useState } from 'react';
import { emptyState } from './types';
import type { AppState } from './types';

export function useTelemetry() {
  const [state, setState] = useState<AppState>(emptyState);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState('');
  const alive = useRef(true);
  const apply = useCallback((value: unknown) => {
    const wrapped = value as { type?: string; data?: AppState };
    const next = wrapped?.type === 'state' ? wrapped.data : value as AppState;
    if (next && typeof next === 'object' && 'ready' in next) {
      setState({ ...emptyState, ...next }); setConnected(true); setError('');
    }
  }, []);
  const refresh = useCallback(async () => {
    try { const response = await apiFetch('/api/state'); if (!response.ok) throw new Error(`HTTP ${response.status}`); apply(await response.json()); }
    catch { if (alive.current) { setConnected(false); setError('The local gateway is offline. Start the ToolShield backend to connect.'); } }
  }, [apply]);
  useEffect(() => {
    alive.current = true; void refresh();
    let ws: WebSocket | undefined; let reconnect: ReturnType<typeof setTimeout>;
    function connect() {
      ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`);
      ws.onmessage = (event) => { try { apply(JSON.parse(event.data)); } catch { /* invalid telemetry is not evidence */ } };
      ws.onclose = () => { if (alive.current) reconnect = setTimeout(connect, 2500); };
      ws.onerror = () => ws?.close();
    }
    connect(); const poll = setInterval(() => void refresh(), 5000);
    return () => { alive.current = false; clearInterval(poll); clearTimeout(reconnect); ws?.close(); };
  }, [apply, refresh]);
  const post = async (path: string, body: unknown = {}) => {
    const response = await apiFetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (!response.ok) { const data = await response.json().catch(() => ({})); throw new Error(data.detail || `Request failed (${response.status}).`); }
    const data = await response.json(); void refresh(); return data;
  };
  return { state, connected, error, post, refresh };
}
