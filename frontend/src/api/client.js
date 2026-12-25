const API_BASE = import.meta.env.VITE_API_BASE || 'http://127.0.0.1:3000';

export async function startScan(payload) {
  const res = await fetch(`${API_BASE}/api/scans`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to start scan');
  return data;
}

export async function getScan(id) {
  const res = await fetch(`${API_BASE}/api/scans/${id}`);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to load scan');
  return data;
}

export async function cancelScan(id) {
  const res = await fetch(`${API_BASE}/api/scans/${id}`, { method: 'DELETE' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Failed to cancel scan');
  return data;
}

export async function deepScan(id, payload) {
  const res = await fetch(`${API_BASE}/api/scans/${id}/deep`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Deep scan failed');
  return data;
}

export function openScanStream(id, handlers) {
  const es = new EventSource(`${API_BASE}/api/scans/${id}/events`);
  const bind = (name, key) => {
    es.addEventListener(name, (e) => {
      try { handlers[key]?.(JSON.parse(e.data)); } catch { /* ignore */ }
    });
  };
  bind('scan_started', 'onStarted');
  bind('host_discovered', 'onHostDiscovered');
  bind('port_updated', 'onPortUpdated');
  bind('fingerprint_ready', 'onFingerprintReady');
  bind('vuln_matched', 'onVulnMatched');
  bind('scan_progress', 'onProgress');
  bind('scan_error', 'onError');
  bind('scan_complete', 'onComplete');
  es.onerror = () => handlers.onSocketError?.();
  return es;
}

export { API_BASE };
