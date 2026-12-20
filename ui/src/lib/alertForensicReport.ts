import type { Alert, AlertAIReview, Node, SOCCase } from './api';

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
  const populated = items.filter(([, value]) => scalar(value) && scalar(value).toLowerCase() !== 'unknown');
  if (!populated.length) return '';
  return `<dl>${populated.map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(scalar(value))}</dd>`).join('')}</dl>`;
}

function lagos(value: unknown): string {
  const timestamp = scalar(value);
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? timestamp : new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Africa/Lagos', dateStyle: 'medium', timeStyle: 'medium',
  }).format(date);
}

function newestFirst(a: unknown, b: unknown): number {
  const firstTime = Date.parse(scalar(a));
  const secondTime = Date.parse(scalar(b));
  if (!Number.isFinite(firstTime)) return Number.isFinite(secondTime) ? 1 : 0;
  if (!Number.isFinite(secondTime)) return -1;
  return secondTime - firstTime;
}

function timeline(alert: Alert, events: Evidence[], references: Evidence[], notes: Evidence[], linkedCase?: SOCCase | null): string {
  const ctx = alert.context ?? {};
  const rows = [
    { time: first(ctx, 'first_seen_at', 'window_started'), label: 'First observation', detail: '' },
    { time: first(ctx, 'last_seen_at', 'window_ended'), label: 'Last observation', detail: '' },
    { time: alert.opened_at, label: 'Alert opened', detail: '' },
    { time: alert.acked_at, label: 'Acknowledged', detail: alert.acked_by },
    { time: alert.resolved_at, label: 'Resolved', detail: alert.resolved_by },
    { time: alert.disposition?.updated_at, label: 'Disposition updated', detail: alert.disposition?.updated_by },
    { time: first(ctx, 'last_notification_at'), label: 'Last notification', detail: first(ctx, 'notification_state') },
    ...events.map((event, index) => ({ time: first(event, 'timestamp'), label: `Contributing event ${index + 1}`, anchor: `E${index + 1}`, detail: first(event, 'event_type', 'topic', 'message') })),
    ...references.map((ref, index) => ({ time: first(ref, 'timestamp'), label: `Evidence reference ${index + 1}`, anchor: `R${index + 1}`, detail: first(ref, 'type', 'request_id', 'correlation_id') })),
    ...notes.map((note) => ({ time: first(note, 'created_at'), label: 'Analyst note recorded', detail: first(note, 'created_by') })),
    ...(linkedCase?.timeline ?? []).map((event) => ({ time: event.timestamp, label: 'SOC case: ' + event.event, detail: event.description })),
  ].filter(({ time }) => Boolean(time));
  rows.sort((a, b) => newestFirst(a.time, b.time));

  if (!rows.length) return '<p>No timestamps were recorded.</p>';
  return `<ol>${rows.map((row) => { const { time, label, detail } = row; const caption = escapeHtml(label); return `<li><strong>${escapeHtml(lagos(time))}</strong> ${'anchor' in row ? `<a href="#${row.anchor}">${caption}</a>` : caption}${detail ? ` · ${escapeHtml(detail)}` : ''}</li>`; }).join('')}</ol>`;
}


export function forensicWithheldNotice(count?: number): string {
  if (!count) return '';
  return count === 1
    ? 'One Gemini finding was withheld because its cited evidence did not support it.'
    : `${count} Gemini findings were withheld because their cited evidence did not support them.`;
}

function renderAlertForensicReport(alert: Alert, tenantName: string, exportedAt: Date, options: ForensicReportOptions): string {
  const ctx = alert.context ?? {};
  const events = records(ctx.contributing_events);
  const references = records(ctx.evidence_refs);
  const notes = records(ctx.analyst_notes);
  const reasons = (Array.isArray(ctx.reasons) ? ctx.reasons : [ctx.reason]).map(scalar).filter(Boolean);
  const confidence = first(ctx, 'confidence', 'threat_confidence');
  const sourceIp = first(ctx, 'src_ip', 'source_ip', 'ip', 'ip_address');
  const title = escapeHtml(alert.title);
  const section = (heading: string, content: string) => '<section><h2>' + heading + '</h2>' + content + '</section>';
  const paragraph = (value: string) => '<p>' + escapeHtml(value) + '</p>';
  const missingNativeIds = events.filter((event) => !scalar(event.source_record_id)).length;
  const linkedCase = options.linkedCase?.tenant_id === alert.tenant_id ? options.linkedCase : null;

  const overview = fields([
    ['Original detector label', alert.title], ['Severity', alert.severity], ['Alert state', alert.state],
    ['Detection source', alert.source], ['Rule ID', alert.rule_id], ['Triggered', lagos(alert.opened_at)],
    ['Tenant', tenantName ? tenantName + ' (' + alert.tenant_id + ')' : alert.tenant_id],
    ['Alert ID', alert.id], ['Owner', linkedCase?.assignee?.name ?? ctx.assigned_to],
  ]);
  const conditions = records(ctx.matched_conditions ?? ctx.conditions);
  const investigation = paragraph(alert.summary || 'The detector did not record a narrative summary.') +
    paragraph(linkedCase?.summary || 'Review the retained evidence, identify which assets or accounts are in scope, and establish whether there is corroboration or impact.') +
    fields([
      ['Signal', first(ctx, 'event_type', 'signal')], ['Category', ctx.category], ['Node ID', alert.node_id ?? ctx.node_id],
      ['Source IP', sourceIp], ['Destination IP', first(ctx, 'dst_ip', 'destination_ip')], ['Application', first(ctx, 'application_name', 'app', 'vhost')],
      ['Observation window (seconds)', first(ctx, 'window_seconds', 'window_s')],
      ['Rule conditions', conditions.map((condition) => [condition.field, condition.operator, condition.value].map(scalar).filter(Boolean).join(' ')).filter(Boolean).join('; ')],
    ]);
  const coverage = fields([
    ['Alert occurrences', ctx.occurrence_count], ['Matched events', ctx.matched_event_count],
    ['Retained event records', events.length], ['Retained evidence references', references.length],
    ['Retained events without native record ID', events.length ? missingNativeIds : ''],
  ]) +
    paragraph(events.length || references.length
      ? 'This report includes the records retained with the alert. Occurrences and attached records are different counts. Source retrieval and completeness were not checked.'
      : 'The alert has no attached event records or evidence references. The detector summary alone does not establish what happened.') +
    (alert.source === 'correlation' && events.length >= 50 ? paragraph('This alert reached the 50-record limit for its retained correlation timeline.') : '') +
    events.map((event, index) => ({ event, index }))
      .sort((a, b) => newestFirst(a.event.timestamp, b.event.timestamp))
      .map(({ event, index }) => '<h3 id="E' + (index + 1) + '">E' + (index + 1) + ' · Contributing event ' + (index + 1) + '</h3>' + fields([
      ['Time', lagos(event.timestamp)], ['Type', first(event, 'event_type', 'topic')], ['Message', event.message],
      ['Host', first(event, 'hostname', 'node_id')], ['Source IP', first(event, 'src_ip', 'source_ip')], ['Destination IP', event.dst_ip],
      ['Account', event.user_name], ['Source system', event.source_os], ['Source channel', event.source_channel],
      ['Event severity', event.severity], ['Control One event ID', event.event_id], ['Source event type ID', event.source_event_id],
      ['Native source record ID', event.source_record_id], ['Path', event.path], ['HTTP status', event.status_code],
      ['Collected at', lagos(event.collected_at)],
    ])).join('') +
    references.map((ref, index) => '<h3 id="R' + (index + 1) + '">R' + (index + 1) + ' · Evidence reference ' + (index + 1) + '</h3>' + fields([
      ['Time', lagos(ref.timestamp)], ['Type', ref.type], ['Request ID', ref.request_id], ['Correlation ID', ref.correlation_id],
      ['Source file', ref.source_file], ['Path', ref.path], ['HTTP status', ref.status_code], ['Collected at', lagos(ref.collected_at)],
    ])).join('');
  const correlation = fields([
    ['Detector confidence', confidence && (/^\d+$/.test(confidence) && alert.source === 'ip_behavior' ? confidence + '%' : confidence)],
    ['Detector score', ctx.score], ['Automatic alert threshold', ctx.auto_alert_threshold],
    ['Observed in retained evidence', Array.from(new Set(events.map((event) => first(event, 'hostname', 'node_id')).filter(Boolean))).join(', ')],
    ['Related signals', linkedCase ? linkedCase.evidence_refs?.length ? 'Observed references in linked case' : 'No case evidence references recorded' : 'Not checked'],
    ['External threat intelligence corroboration', 'Not checked'],
  ]) + (reasons.length ? '<h3>Recorded detector reasons</h3><ul>' + reasons.map((reason) => '<li>' + escapeHtml(reason) + '</li>').join('') + '</ul>' : '');
  const biometricEvents = events.filter((event) => first(event, 'message').toLowerCase()
    .includes('could not determine the identity of the sample'));
  const evidenceLinks = biometricEvents.slice(0, 3).map((event) => {
    const id = 'E' + (events.indexOf(event) + 1);
    return '<a href="#' + id + '">' + id + '</a>';
  }).join(', ');
  const findings = '<h3>Local evidence summary</h3>' +
    (biometricEvents.length
      ? paragraph(biometricEvents.length + ' retained records describe a biometric sample that could not be identified.') +
        '<p>Example retained records: ' + evidenceLinks + '.</p>'
      : paragraph(events.length + ' retained event records and ' + references.length + ' evidence references were included in this review.')) +
    (options.aiReview
      ? (options.aiReview.facts?.length ? '<h3>Recorded facts</h3>' + options.aiReview.facts.map(paragraph).join('') : '') +
        (options.aiReview.evidence_limit ? paragraph(options.aiReview.evidence_limit) : '') +
        (options.aiReview.withheld_findings ? paragraph(forensicWithheldNotice(options.aiReview.withheld_findings)) : '') +
        (options.aiReview.next_check ? paragraph("Next check, not performed. " + options.aiReview.next_check) : '') +
        (options.aiReview.review
          ? '<h3>Google Gemini draft · analyst approval pending</h3>' +
            paragraph(options.aiReview.model + ' reviewed ' + options.aiReview.reviewed + ' of ' + options.aiReview.retained + ' retained records as reduced observations.') +
            paragraph(options.aiReview.review) +
            '<p>AI evidence citations: ' + options.aiReview.citations
              .map((id) => '<a href="#' + escapeHtml(id) + '">' + escapeHtml(id) + '</a>').join(', ') + '</p>'
          : '')
      : paragraph('No AI review draft is included in this export.')) +
    '<h3>Recorded analyst findings</h3>' +
    (!alert.disposition?.reason && !notes.some(note => scalar(note.note)) && !(linkedCase?.notes ?? []).some(note => scalar(note.note))
      ? paragraph('No analyst findings recorded.') : '') +
    (alert.disposition?.reason ? paragraph(alert.disposition.reason) : '') +
    [...notes.map((note) => scalar(note.note)), ...(linkedCase?.notes ?? []).map((note) => note.note)].filter(Boolean).map(paragraph).join('') +
    paragraph('Root cause: Undetermined in the evidence reviewed for this report.');
  const impact = fields([
    ['Acknowledged by', alert.acked_by], ['Acknowledged at', lagos(alert.acked_at)],
    ['Resolved by', alert.resolved_by], ['Resolved at', lagos(alert.resolved_at)],
    ['Next action owner', linkedCase?.assignee?.name ?? ctx.assigned_to],
  ]) + paragraph('Impact and containment: cross-source corroboration and response receipts were not checked for this export.') +
    paragraph('Next steps: validate the underlying source records, record confirmed impact and link any verified response evidence to the case.');
  const disposition = fields([
    ['Disposition', alert.disposition?.value?.replaceAll('_', ' ') || 'No recorded disposition'],
    ['Disposition recorded by', alert.disposition?.updated_by],
    ['Supervisor review', ctx.supervisor_review ? 'Approved' : alert.state !== 'resolved' && alert.disposition?.reason ? 'Pending supervisor approval' : ''],
    ['Supervisor approved by', first(ctx.supervisor_review as Evidence ?? {}, 'approved_by')],
    ['Supervisor approved at', lagos(first(ctx.supervisor_review as Evidence ?? {}, 'approved_at'))],
    ['Disposition recorded at', lagos(alert.disposition?.updated_at)],
    ['Linked SOC case', linkedCase?.case_id ?? 'No linked case available to this review'],
    ['Linked case status', linkedCase?.status], ['Exported at (UTC)', exportedAt.toISOString()],
  ]);
  const metrics = [scalar(ctx.occurrence_count) || 'Unrecorded', String(events.length), String(references.length)];
  const html = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">' +
    '<title>Alert forensic report · ' + title + '</title>' +
    '<style>:root{background:#eef2f3;color:#182b3c;font:16px/1.55 system-ui,sans-serif}body{max-width:62rem;margin:0 auto;padding:2rem}header{background:#101d2e;color:white;padding:2rem;border-radius:12px}h1{font:2.3rem Georgia,serif;margin:.35rem 0}header p{margin:.2rem 0}section{padding:1.1rem 1.6rem;margin-top:1rem;background:white;border:1px solid #d7e0dd;border-radius:10px}h2{color:#08675f;font:1.6rem Georgia,serif;margin:0 0 1rem}h3{font-size:1rem;margin:1rem 0 .35rem}dl{display:grid;grid-template-columns:minmax(9rem,1fr) 3fr;gap:.25rem 1rem}dt{font-weight:700}dd{margin:0;white-space:pre-wrap}li{margin:.4rem 0}pre,body{overflow-wrap:anywhere}pre{white-space:pre-wrap;font-size:.8rem}a{color:#08675f}@media(max-width:540px){body{padding:.7rem}dl{grid-template-columns:1fr}}@media print{body{padding:0}h2,h3,dt{break-after:avoid}}</style></head><body>' +
    '<header data-occurrences="' + escapeHtml(metrics[0]) + '" data-events="' + metrics[1] + '" data-references="' + metrics[2] + '"><p>CONTROL ONE / SECURITY OPERATIONS / RESTRICTED</p><h1>' + title + '</h1><p>Forensic alert report · Times shown in Africa/Lagos (UTC+1), except export timestamps</p></header>' +
    section('Alert Overview and Detection', overview) +
    section('Investigation Summary', investigation) +
    section('Evidence Collection and Coverage', coverage) +
    section('Event Timeline', timeline(alert, events, references, notes, linkedCase)) +
    section('Correlation and Threat Analysis', correlation) +
    section('AI Review and Analyst Findings', findings) +
    section('Impact, Response, and Next Steps', impact) +
    section('Final Disposition and Export Record', disposition) +
    '<details><summary>Complete stored alert record</summary><pre>' + escapeHtml(JSON.stringify(alert, null, 2)) + '</pre></details></body></html>';
  return html;
}

export interface ForensicReportOptions {
  linkedCase?: SOCCase | null;
  aiReview?: AlertAIReview;
  nodeSummary?: Node | null;
}
export function buildAlertForensicReport(alert: Alert, tenantName: string, exportedAt: Date, options: ForensicReportOptions = {}): Blob {
  return new Blob([renderAlertForensicReport(alert, tenantName, exportedAt, options)], { type: 'text/html;charset=utf-8' });
}
export type AlertForensicFormat = 'html' | 'pdf' | 'csv' | 'json';

function spreadsheetCell(value: unknown): string {
  let text = typeof value === 'string' ? value : scalar(value);
  // Keep evidence inert when a spreadsheet interprets cells as formulas.
  if (typeof value === 'string' && /^(?:[\t\r\n]|\s*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20])/u.test(text)) {
    text = "'" + text;
  }
  return '"' + text.replaceAll('"', '""') + '"';
}

function buildAlertEvidenceCSV(alert: Alert, tenantName: string, exportedAt: Date): Blob {
  const context = alert.context ?? {};
  const events = records(context.contributing_events);
  const references = records(context.evidence_refs);
  const notes = records(context.analyst_notes);
  const scope = [alert.id, alert.tenant_id, tenantName, alert.title, alert.severity,
    alert.state, alert.source, alert.rule_id, alert.disposition?.value, exportedAt.toISOString()];
  const header = [
    'Alert ID', 'Tenant ID', 'Tenant', 'Alert title', 'Severity', 'Alert state', 'Detection source',
    'Rule ID', 'Disposition', 'Exported at (UTC)', 'Row type', 'Timestamp (UTC)', 'Event or reference type',
    'Host or node', 'Source IP', 'Destination IP', 'Account', 'Source channel', 'Control One event ID',
    'Source event type ID', 'Native source record ID', 'Request ID', 'Correlation ID', 'Source file',
    'Path', 'HTTP status', 'Actor', 'Detail',
  ];
  const rows: unknown[][] = [
    header,
    [...scope, 'alert summary', utc(alert.opened_at), ...Array(14).fill(''), '',
      [alert.summary, alert.disposition?.reason, 'Recorded occurrences: ' + (scalar(context.occurrence_count) || 'unknown'),
        'Attached events: ' + events.length, 'Evidence references: ' + references.length].filter(Boolean).join(' | ')],
    ...events.map((event) => [
      ...scope, 'contributing event', utc(event.timestamp), first(event, 'event_type', 'topic'),
      first(event, 'hostname', 'node_id'), first(event, 'src_ip', 'source_ip'), event.dst_ip, event.user_name,
      event.source_channel, event.event_id, event.source_event_id, event.source_record_id, event.request_id,
      event.correlation_id, event.source_file, event.path, event.status_code, '', event.message,
    ]),
    ...references.map((ref) => [
      ...scope, 'evidence reference', utc(ref.timestamp), ref.type, first(ref, 'hostname', 'node_id'),
      first(ref, 'src_ip', 'source_ip'), ref.dst_ip, ref.user_name, ref.source_channel, ref.event_id,
      ref.source_event_id, ref.source_record_id, ref.request_id, ref.correlation_id, ref.source_file,
      ref.path, ref.status_code, '', first(ref, 'message', 'description'),
    ]),
    ...notes.map((note) => [
      ...scope, 'analyst note', utc(note.created_at), ...Array(14).fill(''), note.created_by, note.note,
    ]),
  ];
  return new Blob(['\uFEFF', rows.map((row) => row.map(spreadsheetCell).join(',')).join('\r\n'), '\r\n'],
    { type: 'text/csv;charset=utf-8' });
}

export async function buildAlertForensicExport(
  alert: Alert, tenantName: string, exportedAt: Date, format: AlertForensicFormat, options: ForensicReportOptions = {},
): Promise<Blob> {
  switch (format) {
    case 'csv':
      return buildAlertEvidenceCSV(alert, tenantName, exportedAt);
    case 'json':
      return new Blob([JSON.stringify(alert, null, 2), '\n'], { type: 'application/json;charset=utf-8' });
    case 'pdf': {
      const { buildAlertForensicPDF } = await import('./alertForensicPdf');
      return buildAlertForensicPDF(renderAlertForensicReport(alert, tenantName, exportedAt, options), options.nodeSummary);
    }
    case 'html':
      return buildAlertForensicReport(alert, tenantName, exportedAt, options);
  }
}
