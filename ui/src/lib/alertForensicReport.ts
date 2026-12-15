import type { Alert } from './api';

type Evidence = Record<string, unknown>;
type Field = readonly [string, unknown];

function escapeHtml(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

function scalar(value: unknown): string {
  return typeof value === 'string' ? value.trim()
    : typeof value === 'number' || typeof value === 'boolean' ? String(value) : '';
}

function first(record: Evidence, ...keys: string[]): string {
  return keys.map((key) => scalar(record[key])).find(Boolean) ?? '';
}

function records(value: unknown): Evidence[] {
  return Array.isArray(value) ? value.filter((item): item is Evidence => (
    item !== null && typeof item === 'object' && !Array.isArray(item)
  )) : [];
}

function utc(value: unknown): string {
  const text = scalar(value);
  const date = Date.parse(text);
  return Number.isFinite(date) ? new Date(date).toISOString() : text;
}

function fields(items: Field[]): string {
  return `<dl>${items.map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(scalar(value) || 'Unavailable')}</dd>`).join('')}</dl>`;
}

function timeline(alert: Alert, events: Evidence[], references: Evidence[], notes: Evidence[]): string {
  const ctx = alert.context ?? {};
  const rows = [
    { time: first(ctx, 'first_seen_at', 'window_started'), label: 'First observation', detail: '' },
    { time: first(ctx, 'last_seen_at', 'window_ended'), label: 'Last observation', detail: '' },
    { time: alert.opened_at, label: 'Alert opened', detail: '' },
    { time: alert.acked_at, label: 'Acknowledged', detail: alert.acked_by },
    { time: alert.resolved_at, label: 'Resolved', detail: alert.resolved_by },
    { time: alert.disposition?.updated_at, label: 'Disposition updated', detail: alert.disposition?.updated_by },
    { time: first(ctx, 'last_notification_at'), label: 'Last notification', detail: first(ctx, 'notification_state') },
    ...events.map((event, index) => ({ time: first(event, 'timestamp'), label: `Contributing event ${index + 1}`, detail: first(event, 'event_type', 'topic', 'message') })),
    ...references.map((ref, index) => ({ time: first(ref, 'timestamp'), label: `Evidence reference ${index + 1}`, detail: first(ref, 'type', 'request_id', 'correlation_id') })),
    ...notes.map((note) => ({ time: first(note, 'created_at'), label: 'Analyst note recorded', detail: first(note, 'created_by') })),
  ].filter(({ time }) => Boolean(time));
  rows.sort((a, b) => (Date.parse(a.time ?? '') || 0) - (Date.parse(b.time ?? '') || 0));

  if (!rows.length) return '<p>No timestamps were recorded.</p>';
  return `<ol>${rows.map(({ time, label, detail }) => `<li><strong>${escapeHtml(utc(time))}</strong> ${label}${detail ? ` · ${escapeHtml(detail)}` : ''}</li>`).join('')}</ol>`;
}

export function buildAlertForensicReport(alert: Alert, tenantName: string, exportedAt: Date): Blob {
  const ctx = alert.context ?? {};
  const events = records(ctx.contributing_events);
  const references = records(ctx.evidence_refs);
  const notes = records(ctx.analyst_notes);
  const reasons = (Array.isArray(ctx.reasons) ? ctx.reasons : [ctx.reason]).map(scalar).filter(Boolean);
  const confidence = first(ctx, 'confidence', 'threat_confidence');
  const score = first(ctx, 'score');
  const threshold = first(ctx, 'auto_alert_threshold');
  const sourceIp = first(ctx, 'src_ip', 'source_ip', 'ip', 'ip_address');
  const title = escapeHtml(alert.title);
  const section = (heading: string, content: string) => `<section><h2>${heading}</h2>${content}</section>`;
  const snapshot = escapeHtml(JSON.stringify(alert, null, 2));

  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Alert forensic report · ${title}</title>
<style>
  :root { color: #1b2638; background: #edf1f5; font: 16px/1.5 system-ui, sans-serif; }
  body { max-width: 58rem; margin: 2rem auto; padding: 2.5rem; background: white; }
  header { border-bottom: 3px solid #26537d; padding-bottom: 1rem; }
  h1 { line-height: 1.15; margin: .3rem 0; } h2 { margin-bottom: .5rem; color: #214c72; }
  h3 { margin-bottom: .2rem; } dt { font-weight: bold; } dd { margin: 0; white-space: pre-wrap; }
  dl { display: grid; grid-template-columns: minmax(9rem, 1fr) 3fr; gap: .25rem 1rem; }
  li { margin: .3rem 0; } .label { color: #41536a; font-size: .88rem; }
  body, pre { overflow-wrap: anywhere; } pre { white-space: pre-wrap; background: #f2f5f8; padding: 1rem; font-size: .8rem; }
  @media (max-width: 540px) { body { margin: 0; padding: 1rem; } dl { grid-template-columns: 1fr; } }
  @media print { :root { background: white; font-size: 10pt; } body { max-width: none; margin: 0; padding: 0; } h2, h3, dt { break-after: avoid; } }
</style></head><body>
<header><p class="label">CONTROL ONE · ALERT FORENSIC REPORT · RESTRICTED SECURITY INFORMATION</p>
<h1>${title}</h1><p>Exported ${exportedAt.toISOString()} · Times shown in UTC where recorded</p></header>
${section('Executive summary', `<p>${escapeHtml(alert.summary || 'The detector did not record a narrative summary.')}</p>${fields([
    ['Severity', alert.severity], ['Alert state', alert.state], ['Detection source', alert.source],
    ['Source IP', sourceIp], ['Tenant', tenantName ? `${tenantName} (${alert.tenant_id})` : alert.tenant_id], ['Alert ID', alert.id],
  ])}<p>Detector confidence describes the signal. Confirm any compromise, business impact, and containment through independent evidence.</p>`)}
${section('Detection and observed scope', fields([
    ['Signal type', first(ctx, 'event_type', 'signal')], ['Category', ctx.category],
    ['Recorded confidence', confidence ? `${confidence}${/^\d+$/.test(confidence) && alert.source === 'ip_behavior' ? '%' : ''}` : ''],
    ['Detector score', score], ['Automatic alert threshold', threshold], ['Rule ID', alert.rule_id],
    ['Recorded node ID', alert.node_id ?? ctx.node_id], ['Application', first(ctx, 'application_name', 'app', 'vhost')],
    ['Server group', ctx.server_group], ['Source country', first(ctx, 'country', 'country_code')], ['ASN', ctx.asn],
    ['Observation window (seconds)', first(ctx, 'window_seconds', 'window_s')], ['Alert occurrences', ctx.occurrence_count],
    ['Matched events', ctx.matched_event_count], ['Requests', ctx.request_count], ['Inbound bytes', ctx.bytes_in], ['Outbound bytes', ctx.bytes_out],
  ]) + (reasons.length ? `<h3>Detector reasons</h3><ul>${reasons.map((reason) => `<li>${escapeHtml(reason)}</li>`).join('')}</ul>` : ''))}
${section('Timeline', timeline(alert, events, references, notes))}
${section('Retained evidence', `${events.length || references.length ? `<p>${events.length} contributing event(s) and ${references.length} evidence reference(s) retained with this alert. The appendix includes each full retained record and any additional detector evidence.</p>` : '<p>No contributing event records or evidence references are attached to this alert.</p>'}
${events.map((event, index) => `<h3>Contributing event ${index + 1}</h3>${fields([
    ['Time (UTC)', utc(event.timestamp)], ['Type', first(event, 'event_type', 'topic')], ['Message', event.message],
    ['Host', first(event, 'hostname', 'node_id')], ['Source IP', first(event, 'src_ip', 'source_ip')], ['Destination IP', event.dst_ip],
    ['Account', event.user_name], ['Source channel', event.source_channel], ['Event ID', first(event, 'event_id', 'source_event_id')], ['Record ID', event.source_record_id],
  ])}`).join('')}
${references.map((ref, index) => `<h3>Evidence reference ${index + 1}</h3>${fields([
    ['Time (UTC)', utc(ref.timestamp)], ['Type', ref.type], ['Request ID', ref.request_id], ['Correlation ID', ref.correlation_id],
    ['Source file', ref.source_file], ['Path', ref.path], ['HTTP status', ref.status_code],
  ])}`).join('')}`)}
${section('Analyst response', fields([
    ['Assigned analyst', ctx.assigned_to], ['Acknowledged by', alert.acked_by], ['Resolved by', alert.resolved_by],
    ['Disposition', alert.disposition?.value?.replaceAll('_', ' ')], ['Disposition reason', alert.disposition?.reason],
    ['Disposition recorded by', alert.disposition?.updated_by], ['Suppression until (UTC)', utc(alert.disposition?.suppress_until)],
  ]) + notes.map((note) => `<h3>Analyst note</h3>${fields([
    ['Time (UTC)', utc(note.created_at)], ['Recorded by', note.created_by], ['Note', note.note],
  ])}`).join(''))}
${section('Evidence limits and verification', '<p>This report is a point-in-time copy of the stored alert. Retention and collection limits can affect the number of attached records. Source logs, packet captures, separate case history, and enforcement receipts require separate retrieval.</p><p>Use the alert ID, timestamps, and evidence references to check the source records. Record the affected assets, business impact, and containment outcome after verification.</p>')}
${section('Appendix · complete stored alert record', `<pre>${snapshot}</pre>`)}
</body></html>`;

  return new Blob([html], { type: 'text/html;charset=utf-8' });
}
