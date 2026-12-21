import { jsPDF } from 'jspdf';
import type { Node } from './api';

// Built-in PDF fonts cannot represent all Unicode characters. Preserve their
// identity explicitly; HTML and JSON retain the original strings.
function printable(value: string): string {
  return value.replace(/[^\u0020-\u007E\u00A0-\u00FF\r\n\t]/gu, (c) =>
    '[U+' + c.codePointAt(0)?.toString(16).toUpperCase() + ']').replaceAll('\t', '    ');
}

export function buildAlertForensicPDF(html: string, node?: Node | null): Blob {
  const source = new DOMParser().parseFromString(html, 'text/html');
  const pdf = new jsPDF({ unit: 'pt', format: 'a4', compress: true, putOnlyUsedFonts: true });
  const width = pdf.internal.pageSize.getWidth(), height = pdf.internal.pageSize.getHeight();
  const left = 42, right = width - left, content = right - left, bottom = height - 52;
  const title = source.querySelector('h1')?.textContent ?? 'Alert forensic report';
  const sections = new Map(Array.from(source.querySelectorAll('body > section')).map((section) =>
    [section.querySelector('h2')?.textContent ?? '', section]));
  const section = (name: string) => sections.get(name);
  const fields = (node?: Element | null) => {
    const out = new Map<string, string>();
    node?.querySelectorAll(':scope > dl').forEach((dl) => {
      const children = Array.from(dl.children);
      for (let i = 0; i + 1 < children.length; i += 2) out.set(children[i].textContent ?? '', children[i + 1].textContent ?? '');
    });
    return out;
  };
  const overview = fields(section('Alert Overview and Detection'));
  const investigation = fields(section('Investigation Summary'));
  const coverage = fields(section('Evidence Collection and Coverage'));
  const disposition = fields(section('Final Disposition and Export Record'));
  const timelineItems = Array.from(section('Event Timeline')?.querySelectorAll('ol > li') ?? []);
  const lifecycleTime = (label: string) => timelineItems.find(item =>
    (item.textContent ?? '').includes(label))?.querySelector('strong')?.textContent ?? undefined;
  const coverageSection = section('Evidence Collection and Coverage');
  const records = Array.from(coverageSection?.querySelectorAll(':scope > h3[id]') ?? []).map((h) => ({
    id: h.id, label: h.textContent ?? h.id,
    facts: fieldsFromDL(h.nextElementSibling),
  }));
  function fieldsFromDL(dl: Element | null) {
    const m = new Map<string, string>();
    if (dl?.tagName !== 'DL') return m;
    const c = Array.from(dl.children);
    for (let i = 0; i + 1 < c.length; i += 2) m.set(c[i].textContent ?? '', c[i + 1].textContent ?? '');
    return m;
  }
  pdf.setProperties({ title: printable(title), subject: 'Control One alert forensic report', author: 'Control One' });
  let y = 0;
  function header(first = false) {
    pdf.setFillColor('#101D2E').rect(0, 0, width, first ? 115 : 57, 'F');
    pdf.setTextColor('#9FE7D8').setFont('helvetica', 'bold').setFontSize(9);
    pdf.text('CONTROL ONE  /  SECURITY OPERATIONS', left, 27);
    pdf.setTextColor('#FFFFFF').setFont('helvetica', first ? 'bold' : 'normal').setFontSize(first ? 20 : 9);
    if (first) {
      const lines: string[] = pdf.splitTextToSize(printable(title), content);
      pdf.text(lines.slice(0, 2), left, 59);
    } else pdf.text('ALERT FORENSIC REPORT', left, 44);
    y = first ? 136 : 78;
  }
  function ensure(h: number) { if (y + h > bottom) { pdf.addPage(); header(); } }
  function text(value: string, size = 9, bold = false, color = '#243A49', indent = 0) {
    pdf.setFont('helvetica', bold ? 'bold' : 'normal').setFontSize(size);
    const lines: string[] = pdf.splitTextToSize(printable(value || 'Unavailable'), content - indent);
    const lead = size * 1.36;
    for (const line of lines) { ensure(lead + 2); pdf.setTextColor(color).setFont('helvetica', bold ? 'bold' : 'normal').setFontSize(size); pdf.text(line, left + indent, y); y += lead; }
  }
  function heading(value: string, kicker?: string) {
    ensure(85); y += 6;
    if (kicker) { text(kicker.toUpperCase(), 8, true, '#45887D'); y += 4; }
    text(value, 15, true, '#075E57'); y += 3;
    pdf.setDrawColor('#D7E7E2').line(left, y, right, y); y += 10;
  }
  function meta(entries: Array<[string, string | undefined]>) {
    for (let i = 0; i < entries.length; i += 2) {
      const pair = entries.slice(i, i + 2), col = (content - 16) / 2;
      const cells = pair.map(([label, val]) => {
        pdf.setFont('helvetica', 'normal').setFontSize(9);
        return { label, lines: pdf.splitTextToSize(printable(val || 'Unavailable'), col - 16) as string[] };
      });
      const h = 22 + Math.max(...cells.map(c => c.lines.length)) * 11;
      ensure(h + 8);
      cells.forEach((cell, j) => {
        const x = left + j * (col + 16);
        pdf.setFillColor('#F2F7F6').roundedRect(x, y - 9, col, h, 4, 4, 'F');
        pdf.setTextColor('#52736F').setFont('helvetica', 'bold').setFontSize(8).text(printable(cell.label.toUpperCase()), x + 8, y + 2);
        pdf.setTextColor('#182B3C').setFont('helvetica', 'normal').setFontSize(9).text(cell.lines, x + 8, y + 17, { lineHeightFactor: 1.3 });
      }); y += h + 3;
    }
  }
  function paragraphs(node?: Element, skipHeadings = false) {
    if (!node) return;
    for (const child of Array.from(node.children)) {
      if (child.tagName === 'H3' && !skipHeadings) { ensure(34); y += 5; text(child.textContent ?? '', 10, true, '#075E57'); }
      else if (child.tagName === 'P') { text(child.textContent ?? '', 9); y += 5; }
      else if (child.tagName === 'UL') Array.from(child.children).forEach(item => text('- ' + item.textContent, 9));
    }
  }
  header(true);
  const metrics = source.querySelector('header')?.dataset;
  const cards = [['Occurrences', metrics?.occurrences], ['Matched events', coverage.get('Matched events')], ['Retained events', metrics?.events], ['Evidence references', metrics?.references]];
  const cardWidth = (content - 21) / 4;
  cards.forEach(([label, value], index) => {
    const x = left + index * (cardWidth + 7);
    pdf.setFillColor(index === 2 ? '#DEF3EB' : '#F0F5F4').roundedRect(x, y, cardWidth, 54, 5, 5, 'F');
    pdf.setTextColor('#10293A').setFont('helvetica', 'bold').setFontSize(15).text(printable(value || 'N/A'), x + 9, y + 21);
    pdf.setFontSize(7.5).text(label || '', x + 9, y + 40);
  });
  y += 70;
  meta([['Severity', overview.get('Severity')], ['Alert status', overview.get('Alert state')],
    ['Detection source', overview.get('Detection source')], ['Disposition', disposition.get('Disposition')],
    ['Affected asset', fields(section('Correlation and Threat Analysis')).get('Observed in retained evidence') || investigation.get('Node ID')],
    ['Account', Array.from(new Set(records.map(r => r.facts.get('Account')).filter(Boolean))).join(', ') || 'Unavailable']]);
  heading('Investigation overview', 'Alert overview');
  paragraphs(section('Investigation Summary'), true);
  meta([['Signal', investigation.get('Signal')], ['Observation window (seconds)', investigation.get('Observation window (seconds)')],
    ['Rule conditions', investigation.get('Rule conditions')], ['Rule ID', overview.get('Rule ID')],
    ['First observation', lifecycleTime('First observation')], ['Last observation', lifecycleTime('Last observation')],
    ['Alert opened', overview.get('Triggered')], ['Supervisor review', disposition.get('Supervisor review')],
    ...(investigation.get('Source IP') || investigation.get('Destination IP')
      ? [['Source IP', investigation.get('Source IP')], ['Destination IP', investigation.get('Destination IP')]] as Array<[string, string | undefined]> : []),
    ...(investigation.get('Application') ? [['Application', investigation.get('Application')]] as Array<[string, string | undefined]> : [])]);

  heading('Node summary', 'Asset context');
  text('Current node details at export time; they do not establish the node state when the alert occurred.', 8, false, '#526D76');
  meta([['Hostname', node?.hostname], ['Operating system', node?.os], ['Architecture', node?.arch],
    ['Agent version', node?.agent_version], ['Node state', node?.state], ['Last seen', node?.last_seen_at],
    ['Management mode', node?.management_mode], ['Node ID', node?.id]]);

  heading('Detection and activity', 'Activity analysis');
  text('Retained event distribution by classification', 10, true);
  const counts = new Map<string, number>();
  records.filter(r => r.id.startsWith('E')).forEach(r => { const key = r.facts.get('Type') || 'Unclassified'; counts.set(key, (counts.get(key) || 0) + 1); });
  const max = Math.max(1, ...counts.values());
  if (!counts.size) text('No retained event classifications available.', 9);
  for (const [label, count] of counts) {
    ensure(34); text(label + '  ·  ' + count, 9); pdf.setFillColor('#E5EFED').roundedRect(left, y - 3, content, 6, 3, 3, 'F');
    pdf.setFillColor('#168D80').roundedRect(left, y - 3, content * count / max, 6, 3, 3, 'F'); y += 16;
  }
  text('Counts above describe retained records, not total alert occurrences or unique events.', 8, false, '#526D76'); y += 4;
  const dates = new Map<string, number>();
  records.filter(r => r.id.startsWith('E')).forEach(r => {
    const date = (r.facts.get('Time') || '').split(',')[0];
    if (date) dates.set(date, (dates.get(date) || 0) + 1);
  });
  if (dates.size > 1 && dates.size <= 12) {
    ensure(30 + dates.size * 25); text('Retained activity by day', 10, true);
    const peak = Math.max(...dates.values());
    for (const [date, count] of dates) {
      ensure(25); text(date + '  |  ' + count + ' records', 8);
      pdf.setFillColor('#168D80').rect(left, y - 3, content * count / peak, 4, 'F'); y += 10;
    }
    y += 10;
  }
  ensure(50);
  text('Alert lifecycle', 10, true);
  const lifecycle = timelineItems;
  let lifecycleCount = 0;
  for (const item of lifecycle) {
    if (item.querySelector('a[href^="#E"],a[href^="#R"]') || /SOC case: evidence\.linked/.test(item.textContent ?? '')) continue;
    ensure(25);
    pdf.setFillColor('#168D80').circle(left + 4, y - 3, 2.5, 'F');
    text((item.textContent ?? '').trim(), 8.5, false, '#243A49', 14);
    y += 3; lifecycleCount++;
  }
  if (!lifecycleCount) text('No lifecycle timestamps recorded.', 9);

  heading('Correlation, impact and next steps');
  const correlation = fields(section('Correlation and Threat Analysis'));
  meta([['Related signals', correlation.get('Related signals')], ['Threat intelligence', correlation.get('External threat intelligence corroboration')]]);
  paragraphs(section('Impact, Response, and Next Steps'));
  meta(([
    ['Disposition', disposition.get('Disposition')], ['Supervisor review', disposition.get('Supervisor review')],
    ['Linked SOC case', disposition.get('Linked SOC case')], ['Case status', disposition.get('Linked case status')],
    ['Exported at (UTC)', disposition.get('Exported at (UTC)')], ['Supervisor approved at', disposition.get('Supervisor approved at')],
  ] as Array<[string, string | undefined]>).filter(([label, value]) =>
    Boolean(value) || label === 'Disposition'));

  ensure(115);
  heading('Evidence coverage and assurance', 'Evidence');
  const n = records.filter(r => r.id.startsWith('E')).length;
  const withIds = records.filter(r => r.id.startsWith('E') && r.facts.get('Native source record ID')).length;
  text(n ? 'Native record ID coverage: ' + withIds + ' of ' + n + ' retained events'
    : 'Native record ID coverage: not applicable (no retained events)', 10, true);
  ensure(22); pdf.setFillColor('#E5EFED').roundedRect(left, y, content, 7, 3, 3, 'F');
  if (n && withIds) pdf.setFillColor('#168D80').roundedRect(left, y, content * withIds / n, 7, 3, 3, 'F');
  y += 23;
  Array.from(coverageSection?.querySelectorAll(':scope > p') ?? []).forEach(p => { text(p.textContent ?? '', 9); y += 5; });
  text('Evidence integrity and completeness have not been independently verified by this report.', 9);
  ensure(records.length ? 155 : 85);
  heading('Technical evidence index', 'Appendix');
  text('Every retained row is listed, including duplicates. Full original details are available in the JSON export.', 9); y += 7;
  const grouped = new Map<string, typeof records>();
  for (const record of records) {
    const key = [record.facts.get('Source channel') || 'Source unavailable', record.facts.get('Message') || ''].join('\n');
    const group = grouped.get(key) ?? [];
    group.push(record); grouped.set(key, group);
  }
  let previousGroup = '';
  for (const record of Array.from(grouped.values()).flat()) {
    const facts = record.facts;
    const group = [facts.get('Source channel') || 'Source unavailable', facts.get('Message') || ''].join('\n');
    if (group !== previousGroup) {
      ensure(110); y += 5;
      text('SOURCE: ' + (facts.get('Source channel') || 'Unavailable'), 8, true, '#075E57');
      if (facts.get('Message')) text(facts.get('Message')!, 8);
      y += 4; previousGroup = group;
    }
    const primary = [facts.get('Time'), facts.get('Type'), facts.get('Source event type ID') ? 'Event ID ' + facts.get('Source event type ID') : ''].filter(Boolean).join('  |  ');
    const detail = ['Native source record ID', 'Control One event ID', 'Request ID', 'Correlation ID', 'Source file', 'Path', 'HTTP status']
      .filter(k => facts.get(k)).map(k => k + ': ' + facts.get(k)).join('  |  ');
    pdf.setFont('helvetica', 'normal').setFontSize(8);
    const lines: string[] = pdf.splitTextToSize(printable([primary, detail].filter(Boolean).join('\n') || 'Details unavailable'), content - 20);
    const required = 26 + lines.length * 10;
    ensure(Math.min(required, 90));
    text(record.id + '  |  ' + primary, 8, true, '#075E57', 7);
    const remaining = detail ? pdf.splitTextToSize(printable(detail), content - 20) as string[] : [];
    for (const line of remaining) text(line, 8, false, '#243A49', 7);
    y += 5;
  }
  const total = pdf.getNumberOfPages();
  for (let p = 1; p <= total; p++) {
    pdf.setPage(p); pdf.setDrawColor('#D7E0DD').line(left, height - 38, right, height - 38);
    pdf.setFont('helvetica', 'normal').setFontSize(8).setTextColor('#52706E');
    pdf.text('RESTRICTED SECURITY INFORMATION', left, height - 23);
    pdf.text(p + ' / ' + total, right, height - 23, { align: 'right' });
  }
  return pdf.output('blob');
}
