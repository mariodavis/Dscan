import { useCallback, useEffect, useRef, useState } from 'react';
import { cancelScan, deepScan, getScan, openScanStream, startScan } from '../api/client';

const emptyStats = { hosts: 0, openPorts: 0, vulns: 0 };

export function useScanStream() {
  const [scanId, setScanId] = useState(null);
  const [target, setTarget] = useState('');
  const [profile, setProfile] = useState('fast');
  const [status, setStatus] = useState('idle');
  const [progress, setProgress] = useState({ stage: 'idle', message: 'Ready', completed: 0, total: 0 });
  const [error, setError] = useState(null);
  const [hostsMap, setHostsMap] = useState({});
  const [eventsLog, setEventsLog] = useState([]);
  const [stats, setStats] = useState(emptyStats);
  const esRef = useRef(null);
  const pendingRef = useRef({});
  const flushRef = useRef(null);

  const recomputeStats = useCallback((map) => {
    const hosts = Object.values(map);
    const openPorts = hosts.reduce((n, h) => n + (h.ports || []).filter((p) => p.state === 'open').length, 0);
    const vulns = hosts.reduce((n, h) => n + (h.vulns || []).length, 0);
    setStats({ hosts: hosts.length, openPorts, vulns });
  }, []);

  const flush = useCallback(() => {
    flushRef.current = null;
    const pending = pendingRef.current;
    pendingRef.current = {};
    const keys = Object.keys(pending);
    if (!keys.length) return;
    setHostsMap((prev) => {
      const next = { ...prev };
      for (const ip of keys) {
        const patch = pending[ip];
        const existing = next[ip] || { ip, status: 'unknown', ports: [], vulns: [], traceroute_hops: [], source: '' };
        next[ip] = mergeHost(existing, patch);
      }
      recomputeStats(next);
      return next;
    });
  }, [recomputeStats]);

  const queueHost = useCallback((hostPatch) => {
    if (!hostPatch?.ip) return;
    const ip = hostPatch.ip;
    pendingRef.current[ip] = mergeHost(pendingRef.current[ip] || { ip, ports: [], vulns: [], traceroute_hops: [] }, hostPatch);
    if (!flushRef.current) flushRef.current = requestAnimationFrame(flush);
  }, [flush]);

  const log = useCallback((line) => {
    setEventsLog((prev) => [line, ...prev].slice(0, 120));
  }, []);

  const closeStream = useCallback(() => {
    if (esRef.current) { esRef.current.close(); esRef.current = null; }
  }, []);

  useEffect(() => () => { closeStream(); if (flushRef.current) cancelAnimationFrame(flushRef.current); }, [closeStream]);

  const begin = useCallback(async (nextTarget, nextProfile) => {
    setError(null);
    setHostsMap({});
    setEventsLog([]);
    setStats(emptyStats);
    setTarget(nextTarget);
    setProfile(nextProfile);
    setStatus('starting');
    setProgress({ stage: 'starting', message: 'Starting scan...', completed: 0, total: 0 });
    closeStream();
    const res = await startScan({ target: nextTarget, profile: nextProfile, deep: nextProfile === 'detailed' });
    setScanId(res.scan_id);
    setStatus('running');
    log(`scan started: ${res.scan_id}`);
    const es = openScanStream(res.scan_id, {
      onStarted: (e) => log(`target ${e.data?.target || nextTarget} (${e.data?.profile || nextProfile})`),
      onHostDiscovered: (e) => { queueHost({ ...e.data?.host, source: e.data?.host?.source || 'discovery' }); log(`discovered ${e.data?.host?.ip}`); },
      onPortUpdated: (e) => { queueHost({ ip: e.data?.ip, ports: e.data?.ports || [] }); },
      onFingerprintReady: (e) => { queueHost({ ...e.data?.host, source: e.data?.host?.source || 'fingerprint' }); log(`fingerprinted ${e.data?.host?.ip}`); },
      onVulnMatched: (e) => { queueHost({ ip: e.data?.ip, vulns: e.data?.vulns || [], risk_score: e.data?.risk_score }); log(`vulns ${e.data?.ip}: ${(e.data?.vulns||[]).length}`); },
      onProgress: (e) => { setProgress({ stage: e.data?.stage || 'running', message: e.data?.message || '', completed: e.data?.completed || 0, total: e.data?.total || 0 }); },
      onError: (e) => { const msg = e.data?.message || 'scan error'; log(`error: ${msg}`); if (e.data?.fatal) { setError(msg); setStatus('error'); closeStream(); } },
      onComplete: (e) => { log(e.data?.message || 'scan complete'); setStatus('complete'); setProgress((p) => ({ ...p, stage: 'complete', message: e.data?.message || 'Complete' })); closeStream(); },
      onSocketError: () => { /* EventSource auto-retries; keep quiet */ },
    });
    esRef.current = es;
    return res.scan_id;
  }, [closeStream, log, queueHost]);

  const stop = useCallback(async () => {
    if (!scanId) return;
    await cancelScan(scanId);
    setStatus('cancelled');
    log('cancel requested');
    closeStream();
  }, [scanId, closeStream, log]);

  const runDeepScan = useCallback(async (ip, ports) => {
    if (!scanId) throw new Error('No active scan');
    const res = await deepScan(scanId, { scan_id: scanId, ip, ports });
    if (res.host) queueHost(res.host);
    log(`deep scan complete: ${ip}`);
    return res.host;
  }, [scanId, queueHost, log]);

  const refresh = useCallback(async () => {
    if (!scanId) return;
    const snap = await getScan(scanId);
    const map = {};
    for (const h of snap.hosts || []) map[h.ip] = h;
    setHostsMap(map);
    recomputeStats(map);
  }, [scanId, recomputeStats]);

  return {
    scanId, target, profile, status, progress, error, hosts: Object.values(hostsMap).sort((a,b)=>a.ip.localeCompare(b.ip)), stats, eventsLog,
    start: begin, stop, runDeepScan, refresh, setError,
  };
}

function mergeHost(a, b) {
  const out = { ...a, ...b };
  out.ports = mergePorts(a.ports || [], b.ports || []);
  out.vulns = mergeVulns(a.vulns || [], b.vulns || []);
  out.traceroute_hops = Array.from(new Set([...(a.traceroute_hops || []), ...(b.traceroute_hops || [])]));
  if (!out.hostname && a.hostname) out.hostname = a.hostname;
  if (!out.os && a.os) out.os = a.os;
  if (!out.mac && a.mac) out.mac = a.mac;
  if (!out.vendor && a.vendor) out.vendor = a.vendor;
  if (!out.status || out.status === 'unknown') out.status = b.status || a.status || 'unknown';
  if (!out.source) out.source = a.source || b.source;
  if (typeof out.risk_score !== 'number') out.risk_score = a.risk_score || 0;
  return out;
}

function mergePorts(a, b) {
  const map = new Map();
  for (const p of [...a, ...b]) {
    const k = `${p.protocol || 'tcp'}/${p.port}`;
    const prev = map.get(k) || {};
    map.set(k, { ...prev, ...p, cpe: Array.from(new Set([...(prev.cpe||[]), ...(p.cpe||[])])) });
  }
  return Array.from(map.values()).sort((x,y)=>x.port-y.port);
}

function mergeVulns(a, b) {
  const map = new Map();
  for (const v of [...a, ...b]) map.set(`${v.cve}|${v.port}`, { ...(map.get(`${v.cve}|${v.port}`)||{}), ...v });
  return Array.from(map.values());
}
