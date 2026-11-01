import { useEffect, useState } from 'react';
import { Customs } from './Customs';
import { SideBySide } from './SideBySide';

const PAGES = [
  { id: 'sidebyside', label: 'Side by side' },
  { id: 'customs', label: 'Tool Customs · 5 agents' },
] as const;
type Page = typeof PAGES[number]['id'];

const fromHash = (): Page => {
  const page = location.hash.slice(1).split('?')[0];
  return (PAGES.some(p => p.id === page) ? page : 'sidebyside') as Page;
};

export default function App() {
  const [page, setPage] = useState<Page>(fromHash);
  useEffect(() => {
    const sync = () => setPage(fromHash());
    window.addEventListener('hashchange', sync);
    return () => window.removeEventListener('hashchange', sync);
  }, []);
  const go = (next: Page) => { setPage(next); history.replaceState(null, '', `#${next}`); };
  return <>
    <header className="topbar"><div className="topbar-inner">
      <div className="brand"><span className="brand-mark" aria-hidden>TS</span>ToolShield</div>
      <nav className="tabs" aria-label="Pages">{PAGES.map(p => <button key={p.id} className={`tab ${page === p.id ? 'active' : ''}`}
        aria-current={page === p.id ? 'page' : undefined} onClick={() => go(p.id)}>{p.label}</button>)}</nav>
    </div></header>
    {/* Both pages stay mounted so a loaded run and a selected passport survive tab switches. */}
    <main hidden={page !== 'sidebyside'}><SideBySide/></main>
    <main hidden={page !== 'customs'}><Customs/></main>
  </>;
}
