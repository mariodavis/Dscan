import { useEffect, useMemo, useRef } from 'react';
import { DataSet } from 'vis-data';
import { Network } from 'vis-network';

function nodeLabel(host) {
  const name = host.hostname ? `\n${host.hostname}` : '';
  const os = host.os ? `\n[${shortOs(host.os)}]` : '';
  return `${host.ip}${name}${os}`;
}

function shortOs(os) {
  const s = os.toLowerCase();
  if (s.includes('windows')) return 'Windows';
  if (s.includes('linux')) return 'Linux';
  if (s.includes('mac') || s.includes('darwin')) return 'macOS';
  if (s.includes('router') || s.includes('ios')) return 'Router';
  return os.split(' ')[0].slice(0, 16);
}

function nodeColor(host) {
  const risk = host.risk_score || 0;
  if (risk >= 60) return { background: '#3f1d2e', border: '#fb7185', highlight: { background: '#4c1d2f', border: '#fda4af' } };
  if (risk >= 25) return { background: '#3a2a12', border: '#f59e0b', highlight: { background: '#4a3410', border: '#fbbf24' } };
  if ((host.ports || []).some((p) => p.state === 'open')) return { background: '#0f2f2a', border: '#34d399', highlight: { background: '#123b35', border: '#6ee7b7' } };
  return { background: '#172033', border: '#64748b', highlight: { background: '#1e293b', border: '#94a3b8' } };
}

function nodeShape(host) {
  const src = (host.source || '').toLowerCase();
  if (src.includes('gateway')) return 'diamond';
  if (src.includes('arp')) return 'dot';
  return 'dot';
}

export default function TopologyGraph({ hosts, selectedIp, onSelect }) {
  const containerRef = useRef(null);
  const networkRef = useRef(null);
  const nodesRef = useRef(null);
  const edgesRef = useRef(null);
  const onSelectRef = useRef(onSelect);

  useEffect(() => {
    if (!containerRef.current || networkRef.current) return;
    nodesRef.current = new DataSet([]);
    edgesRef.current = new DataSet([]);
    const network = new Network(containerRef.current, { nodes: nodesRef.current, edges: edgesRef.current }, {
      nodes: {
        shape: 'dot',
        size: 18,
        font: { color: '#e2e8f0', face: 'ui-monospace, SFMono-Regular, Menlo, monospace', size: 12, multi: true },
        borderWidth: 2,
        shadow: { enabled: true, color: 'rgba(0,0,0,0.35)', size: 8 },
      },
      edges: {
        color: { color: '#334155', highlight: '#818cf8' },
        width: 1.5,
        smooth: { type: 'dynamic' },
        font: { color: '#64748b', size: 9, strokeWidth: 0 },
      },
      physics: {
        enabled: true,
        solver: 'barnesHut',
        barnesHut: { gravitationalConstant: -3500, centralGravity: 0.15, springLength: 140, springConstant: 0.03, damping: 0.35 },
        stabilization: { iterations: 200, fit: true },
      },
      interaction: { hover: true, tooltipDelay: 120 },
      layout: { improvedLayout: true },
    });

    onSelectRef.current = onSelect;
    const handleSelect = (params) => {
      if (params.nodes.length > 0) onSelectRef.current?.(params.nodes[0]);
    };
    network.on('click', handleSelect);
    network.once('stabilizationIterationsDone', () => {
      network.setOptions({ physics: { enabled: false } });
    });
    networkRef.current = network;
    return () => { network.off('click', handleSelect); network.destroy(); networkRef.current = null; };
  }, [onSelect]);

  const model = useMemo(() => {
    const nodes = [];
    const edges = [];
    const seen = new Set();
    const gateway = hosts.find((h) => (h.source || '').includes('gateway')) || hosts.find((h) => h.hostname === 'gateway');
    const gatewayId = gateway?.ip;

    for (const host of hosts) {
      seen.add(host.ip);
      const openPorts = (host.ports || []).filter((p) => p.state === 'open').length;
      const vulnCount = (host.vulns || []).length;
      nodes.push({
        id: host.ip,
        label: nodeLabel(host),
        color: nodeColor(host),
        shape: nodeShape(host),
        size: gatewayId === host.ip ? 28 : 18,
        borderWidth: selectedIp === host.ip ? 3 : 2,
        title: `<b>${host.ip}</b>${host.hostname ? `<br/>${host.hostname}` : ''}${host.os ? `<br/>OS: ${host.os}` : ''}<br/>Open ports: ${openPorts}<br/>Risk: ${host.risk_score || 0}${vulnCount ? `<br/>CVEs: ${vulnCount}` : ''}`,
      });
    }

    for (const host of hosts) {
      if (gatewayId && host.ip !== gatewayId) {
        edges.push({ id: `${gatewayId}->${host.ip}`, from: gatewayId, to: host.ip, dashes: (host.source || '') === 'arp' });
      }
      // traceroute edges when available
      const hops = (host.traceroute_hops || []).filter(Boolean);
      if (hops.length > 1) {
        for (let i = 0; i < hops.length - 1; i++) {
          const a = hops[i]; const b = hops[i + 1];
          if (seen.has(a) && seen.has(b)) edges.push({ id: `trace-${a}-${b}-${host.ip}`, from: a, to: b, color: { color: '#475569' }, dashes: true, width: 1 });
        }
      }
    }
    return { nodes, edges };
  }, [hosts, selectedIp]);

  useEffect(() => {
    const nodesDs = nodesRef.current;
    const edgesDs = edgesRef.current;
    if (!nodesDs || !edgesDs) return;

    const nextIds = new Set(model.nodes.map((n) => n.id));
    const existing = nodesDs.getIds();
    const toRemove = existing.filter((id) => !nextIds.has(id));
    if (toRemove.length) nodesDs.remove(toRemove);

    const updates = [];
    const adds = [];
    for (const n of model.nodes) {
      if (nodesDs.get(n.id)) updates.push(n); else adds.push(n);
    }
    if (adds.length) nodesDs.add(adds);
    if (updates.length) nodesDs.update(updates);

    const edgeIds = new Set(model.edges.map((e) => e.id));
    const existingEdges = edgesDs.getIds();
    const removeEdges = existingEdges.filter((id) => !edgeIds.has(id));
    if (removeEdges.length) edgesDs.remove(removeEdges);
    const eAdds = []; const eUpdates = [];
    for (const e of model.edges) { if (edgesDs.get(e.id)) eUpdates.push(e); else eAdds.push(e); }
    if (eAdds.length) edgesDs.add(eAdds);
    if (eUpdates.length) edgesDs.update(eUpdates);
  }, [model]);

  useEffect(() => {
    const network = networkRef.current;
    if (!network || !selectedIp) return;
    if (network.body.data.nodes.get(selectedIp)) {
      network.selectNodes([selectedIp]);
    }
  }, [selectedIp]);

  return <div ref={containerRef} className="h-full w-full" />;
}
