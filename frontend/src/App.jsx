import { useMemo, useState } from 'react';
import TopologyGraph from './components/TopologyGraph';
import { useScanStream } from './hooks/useScanStream';

const sevColor = { critical: 'text-rose-300 border-rose-500/40 bg-rose-500/10', high: 'text-orange-300 border-orange-500/40 bg-orange-500/10', medium: 'text-amber-300 border-amber-500/40 bg-amber-500/10', low: 'text-sky-300 border-sky-500/40 bg-sky-500/10', info: 'text-slate-300 border-slate-600 bg-slate-800/60', unknown: 'text-slate-300 border-slate-600 bg-slate-800/60' };

export default function App() {
  const scan = useScanStream();
  const [targetInput, setTargetInput] = useState('192.168.1.0/24');
  const [profile, setProfile] = useState('fast');
  const [selectedIp, setSelectedIp] = useState(null);
  const [query, setQuery] = useState('');
  const [minSeverity, setMinSeverity] = useState('all');
  const [deepBusy, setDeepBusy] = useState(false);

  const selected = useMemo(() => scan.hosts.find((h) => h.ip === selectedIp) || null, [scan.hosts, selectedIp]);

  const filteredHosts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return scan.hosts.filter((h) => {
      const text = [h.ip, h.hostname, h.os, ...(h.ports || []).map((p) => `${p.port} ${p.service || ''} ${p.banner || ''}`), ...(h.vulns || []).map((v) => v.cve || '')].join(' ').toLowerCase();
      if (q && !text.includes(q)) return false;
      if (minSeverity !== 'all') {
        const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4, unknown: 0 };
        const need = rank[minSeverity] ?? 0;
        const has = (h.vulns || []).some((v) => (rank[(v.severity || 'unknown').toLowerCase()] ?? 0) >= need);
        if (!has) return false;
      }
      return true;
    });
  }, [scan.hosts, query, minSeverity]);

  const onStart = async (e) => {
    e.preventDefault();
    try {
      await scan.start(targetInput.trim(), profile);
    } catch (err) {
      scan.setError(err.message || String(err));
    }
  };

  const onDeepScan = async () => {
    if (!selected) return;
    const ports = (selected.ports || []).filter((p) => p.state === 'open').map((p) => p.port);
    if (!ports.length) return;
    setDeepBusy(true);
    try { await scan.runDeepScan(selected.ip, ports.slice(0, 32)); }
    catch (err) { scan.setError(err.message || String(err)); }
    finally { setDeepBusy(false); }
  };

  return (
    <div className="h-screen w-screen overflow-hidden bg-[#0a0f14] text-slate-100">
      <div className="flex h-full">
        <aside className="flex w-[340px] shrink-0 flex-col border-r border-slate-800/90 bg-[#0d141c]">
          <div className="border-b border-slate-800/90 px-4 py-4">
            <div className="flex items-center gap-2">
              <div className="h-2.5 w-2.5 rounded-full bg-emerald-400 shadow-[0_0_12px_rgba(52,211,153,0.9)]" />
              <div>
                <h1 className="text-sm font-bold tracking-[0.22em] text-emerald-300">DSCAN</h1>
                <p className="text-[11px] text-slate-500">streaming network topology mapper</p>
              </div>
            </div>
          </div>

          <form onSubmit={onStart} className="space-y-3 border-b border-slate-800/90 px-4 py-4">
            <label className="block">
              <span className="mb-1 block text-[10px] uppercase tracking-wider text-slate-500">Target (IP / CIDR / host)</span>
              <input value={targetInput} onChange={(e) => setTargetInput(e.target.value)} className="w-full rounded border border-slate-700 bg-slate-950/80 px-3 py-2 text-sm text-slate-100 outline-none focus:border-emerald-500/70" placeholder="192.168.1.0/24" />
            </label>
            <div className="flex gap-2">
              <label className="flex-1">
                <span className="mb-1 block text-[10px] uppercase tracking-wider text-slate-500">Profile</span>
                <select value={profile} onChange={(e) => setProfile(e.target.value)} className="w-full rounded border border-slate-700 bg-slate-950/80 px-3 py-2 text-sm outline-none focus:border-emerald-500/70">
                  <option value="fast">Fast (discovery + version)</option>
                  <option value="detailed">Detailed (OS + deeper)</option>
                </select>
              </label>
            </div>
            <div className="flex gap-2">
              <button type="submit" disabled={scan.status === 'running' || scan.status === 'starting'} className="flex-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs font-semibold tracking-wide text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-40">
                {scan.status === 'running' || scan.status === 'starting' ? 'SCANNING...' : 'START SCAN'}
              </button>
              <button type="button" onClick={scan.stop} disabled={scan.status !== 'running'} className="rounded border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40">CANCEL</button>
            </div>
            {scan.error && <div className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-[11px] text-rose-200">{scan.error}</div>}
          </form>

          <div className="grid grid-cols-3 gap-2 border-b border-slate-800/90 px-4 py-3 text-center">
            <Stat label="Hosts" value={scan.stats.hosts} />
            <Stat label="Open Ports" value={scan.stats.openPorts} />
            <Stat label="CVEs" value={scan.stats.vulns} />
          </div>

          <div className="space-y-2 border-b border-slate-800/90 px-4 py-3">
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter host / port / service / CVE" className="w-full rounded border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200 outline-none focus:border-slate-600" />
            <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} className="w-full rounded border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs text-slate-200 outline-none">
              <option value="all">All severities</option>
              <option value="low">Low+</option>
              <option value="medium">Medium+</option>
              <option value="high">High+</option>
              <option value="critical">Critical only</option>
            </select>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto px-2 py-2">
            <div className="px-2 pb-2 text-[10px] uppercase tracking-wider text-slate-500">Discovered hosts ({filteredHosts.length})</div>
            {filteredHosts.length === 0 && <div className="px-3 py-6 text-center text-xs text-slate-600">No hosts yet. Start a scan to populate the map.</div>}
            {filteredHosts.map((h) => {
              const open = (h.ports || []).filter((p) => p.state === 'open').length;
              const vulns = (h.vulns || []).length;
              return (
                <button key={h.ip} onClick={() => setSelectedIp(h.ip)} className={`mb-1 w-full rounded border px-3 py-2 text-left ${selectedIp === h.ip ? 'border-emerald-500/40 bg-emerald-500/10' : 'border-transparent bg-slate-900/30 hover:border-slate-800 hover:bg-slate-900/70'}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-semibold text-slate-200">{h.ip}</span>
                    <span className={`text-[10px] ${h.status === 'up' ? 'text-emerald-400' : 'text-slate-500'}`}>{h.status || 'unknown'}</span>
                  </div>
                  <div className="mt-1 truncate text-[10px] text-slate-500">{h.hostname || h.os || h.source || '—'}</div>
                  <div className="mt-1 flex gap-2 text-[10px] text-slate-400">
                    <span>{open} open</span>
                    {vulns > 0 && <span className="text-amber-300">{vulns} cve</span>}
                    {h.risk_score > 0 && <span className="text-rose-300">risk {h.risk_score}</span>}
                  </div>
                </button>
              );
            })}
          </div>
        </aside>

        <main className="relative min-w-0 flex-1">
          <div className="absolute left-4 top-4 z-10 rounded border border-slate-800 bg-slate-950/75 px-3 py-2 backdrop-blur">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">Live topology</div>
            <div className="text-xs text-slate-300">{scan.target || 'No target'} {scan.scanId ? <span className="text-slate-600">• {scan.scanId.slice(0, 8)}</span> : null}</div>
            <div className="mt-1 text-[11px] text-emerald-300/90">{scan.progress.message || 'Idle'}</div>
            {scan.progress.total > 0 && <div className="mt-1 text-[10px] text-slate-500">{scan.progress.completed}/{scan.progress.total} ({scan.progress.stage})</div>}
          </div>
          <div className="absolute bottom-4 left-4 z-10 max-w-[420px] rounded border border-slate-800 bg-slate-950/70 px-3 py-2 text-[10px] text-slate-400 backdrop-blur">
            <div className="mb-1 uppercase tracking-wider text-slate-500">Event log</div>
            <div className="max-h-28 space-y-1 overflow-y-auto">
              {scan.eventsLog.length === 0 ? <div className="text-slate-600">Waiting for events...</div> : scan.eventsLog.slice(0, 8).map((l, i) => <div key={i} className="truncate">{l}</div>)}
            </div>
          </div>
          <TopologyGraph hosts={filteredHosts} selectedIp={selectedIp} onSelect={setSelectedIp} />
        </main>

        <aside className="flex w-[390px] shrink-0 flex-col border-l border-slate-800/90 bg-[#0d141c]">
          <div className="flex items-center justify-between border-b border-slate-800/90 px-4 py-4">
            <div>
              <h2 className="text-xs font-bold uppercase tracking-[0.18em] text-slate-200">Host Inspector</h2>
              <p className="text-[11px] text-slate-500">ports, banners, CVE matches</p>
            </div>
            {selected && <button onClick={() => setSelectedIp(null)} className="text-xs text-slate-500 hover:text-slate-200">[clear]</button>}
          </div>

          {!selected ? (
            <div className="flex flex-1 items-center justify-center px-8 text-center text-sm text-slate-600">Select a node on the graph or from the host list.</div>
          ) : (
            <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4">
              <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
                <div className="text-[10px] uppercase tracking-wider text-slate-500">Target node</div>
                <div className="mt-1 text-sm font-semibold text-emerald-300">{selected.ip}</div>
                <div className="mt-1 text-xs text-slate-400">{selected.hostname || 'No hostname'} {selected.os ? `• ${selected.os}` : ''}</div>
                <div className="mt-2 flex flex-wrap gap-2 text-[10px]">
                  <Badge>{selected.status || 'unknown'}</Badge>
                  <Badge>{selected.source || 'scan'}</Badge>
                  <Badge>risk {selected.risk_score || 0}</Badge>
                </div>
              </div>

              <div className="mt-4 flex items-center justify-between">
                <h3 className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">Open services</h3>
                <button onClick={onDeepScan} disabled={deepBusy || scan.status !== 'running' && scan.status !== 'complete'} className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10px] text-amber-200 hover:bg-amber-500/20 disabled:opacity-40">
                  {deepBusy ? 'Running NSE...' : 'Deep vuln scan'}
                </button>
              </div>
              <div className="mt-2 space-y-2">
                {(selected.ports || []).length === 0 && <div className="rounded border border-slate-800/80 bg-slate-950/40 p-3 text-xs text-slate-500">No open ports observed yet.</div>}
                {(selected.ports || []).map((p) => (
                  <div key={`${p.protocol}-${p.port}`} className="rounded border border-slate-800/80 bg-slate-950/50 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-indigo-300">{p.port}/{(p.protocol || 'tcp').toUpperCase()} <span className="text-slate-400">{p.service || 'unknown'}</span></div>
                      <span className={`text-[10px] ${p.state === 'open' ? 'text-emerald-400' : 'text-slate-500'}`}>{p.state}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-400 break-words">{p.banner || [p.product, p.version, p.extrainfo].filter(Boolean).join(' ') || 'No banner'}</div>
                    {(p.cpe || []).length > 0 && <div className="mt-1 text-[10px] text-slate-600 break-all">{p.cpe.join(', ')}</div>}
                  </div>
                ))}
              </div>

              <h3 className="mt-5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">Matched CVEs / findings</h3>
              <div className="mt-2 space-y-2">
                {(selected.vulns || []).length === 0 && <div className="rounded border border-slate-800/80 bg-slate-950/40 p-3 text-xs text-slate-500">No local CVE matches yet. Load a CVE index in `cve_data/` or run deep scan.</div>}
                {(selected.vulns || []).map((v, i) => {
                  const sev = (v.severity || 'unknown').toLowerCase();
                  return (
                    <div key={`${v.cve}-${v.port}-${i}`} className={`rounded border p-3 ${sevColor[sev] || sevColor.unknown}`}>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold">{v.cve}</span>
                        <span className="text-[10px] uppercase">{sev}{v.score ? ` ${v.score}` : ''}</span>
                      </div>
                      <div className="mt-1 text-[11px] opacity-90">{v.summary || 'No summary'}</div>
                      <div className="mt-1 text-[10px] opacity-70">port {v.port || '—'} {v.service ? `• ${v.service}` : ''}</div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

function Stat({ label, value }) {
  return (
    <div className="rounded border border-slate-800/80 bg-slate-950/40 px-2 py-2">
      <div className="text-lg font-semibold text-slate-100">{value}</div>
      <div className="text-[10px] uppercase tracking-wider text-slate-500">{label}</div>
    </div>
  );
}

function Badge({ children }) {
  return <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300">{children}</span>;
}
