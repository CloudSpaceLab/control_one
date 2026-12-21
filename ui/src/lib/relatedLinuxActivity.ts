import type { Alert, TelemetryLog } from './api';

export function linuxActivityScope(alert: Alert) {
  const raw = alert.context?.contributing_events;
  const events = Array.isArray(raw) ? raw.filter((item): item is Record<string, unknown> => !!item && typeof item === 'object') : [];
  const linuxAuth = events.some(event => String(event.source_os ?? '').toLowerCase() === 'linux' && /auth|ssh|login/i.test(String(event.event_type ?? '')));
  const nodes = Array.from(new Set(events.map(event => String(event.node_id ?? '')).filter(Boolean)));
  const node = alert.node_id || (nodes.length === 1 ? nodes[0] : '');
  const latest = Math.max(0, ...events.map(event => Date.parse(String(event.timestamp ?? ''))).filter(Number.isFinite));
  if (!linuxAuth || !alert.tenant_id || !node || nodes.some(id => id !== node) || !latest) return { linuxAuth, query: null };
  return { linuxAuth, query: { tenant_id: alert.tenant_id, node_id: node,
    since: new Date(latest - 300_000).toISOString(), until: new Date(latest + 300_000).toISOString(), limit: 200 } };
}

export function isRelevantLinuxActivity(log: TelemetryLog) {
  const source = (log.log_source ?? '').toLowerCase();
  const program = (log.log_program ?? '').toLowerCase();
  return (source.includes('auth.log') || source.includes('secure') || source.includes('journald') || program.includes('ssh')) &&
    /failed password|failed publickey|accepted password|accepted publickey|authentication failure|invalid user|session opened|session closed/i.test(log.log_message);
}
