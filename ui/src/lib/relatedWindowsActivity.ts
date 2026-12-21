import type { Alert, TelemetryLog } from './api';

export function windowsActivityScope(alert: Alert) {
  const raw = alert.context?.contributing_events;
  const events = Array.isArray(raw) ? raw.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object') : [];
  const biometric = events.some(event => String(event.source_channel ?? '').toLowerCase().includes('biometrics'));
  const nodes = Array.from(new Set(events.map(event => String(event.node_id ?? '')).filter(Boolean)));
  const node = alert.node_id || (nodes.length === 1 ? nodes[0] : '');
  const latest = Math.max(0, ...events.map(event => Date.parse(String(event.timestamp ?? ''))).filter(Number.isFinite));
  if (!biometric || !node || !latest || !alert.tenant_id) return { biometric, query: null };
  return { biometric, query: {
    tenant_id: alert.tenant_id, node_id: node,
    since: new Date(latest - 300_000).toISOString(), until: new Date(latest + 300_000).toISOString(), limit: 200,
  } };
}

export function isRelevantWindowsActivity(log: TelemetryLog): boolean {
  const labels = log.labels ?? {};
  const channel = (labels['control_one.windows.channel'] || log.log_source || '').toLowerCase();
  const code = labels['control_one.windows.event_id'] || '';
  return channel.includes('biometrics') || (channel === 'security' &&
    (['4624', '4625'].includes(code) || /an account was successfully logged on|an account failed to log on/i.test(log.log_message)));
}
