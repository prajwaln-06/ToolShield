import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { apiFetch } from './apiFetch';

export type Tone = 'red' | 'green' | 'amber' | 'grey' | 'blue';

export function Pill({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <span className={`pill ${tone}`}>{children}</span>;
}

export function verdictTone(verdict?: string | null): Tone {
  if (verdict === 'MALICIOUS') return 'red';
  if (verdict === 'CLEAN') return 'green';
  if (verdict === 'SUSPICIOUS' || verdict === 'INCONCLUSIVE') return 'amber';
  return 'grey';
}

export function statusTone(status?: string | null): Tone {
  if (!status) return 'grey';
  if (/^active$/i.test(status)) return 'green';
  if (/suspend|revok|expir|invalid/i.test(status)) return 'red';
  return 'grey';
}

/** Poll a read-only JSON endpoint. Errors are surfaced, stale values are kept. */
export function usePolling<T>(url: string | null, pick: (value: unknown) => T, initial: T, everyMs = 3000) {
  const [value, setValue] = useState<T>(initial);
  const [error, setError] = useState('');
  useEffect(() => {
    setValue(initial); setError('');
    if (!url) return;
    const controller = new AbortController();
    const refresh = async () => {
      try {
        const response = await apiFetch(url, { signal: controller.signal });
        if (!response.ok) throw new Error(`${url} unavailable.`);
        setValue(pick(await response.json())); setError('');
      } catch (e) { if (!controller.signal.aborted) setError(String(e)); }
    };
    void refresh();
    const timer = setInterval(() => void refresh(), everyMs);
    return () => { controller.abort(); clearInterval(timer); };
  }, [url, everyMs]);
  return [value, error] as const;
}
