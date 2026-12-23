import { jsPDF } from 'jspdf';
import { assessmentLabel, type ForensicArtifact, type ServerInvestigation } from './types';
import { preliminaryActivity } from './preliminaryEvidence';
import { reportTime, serverReportSummary } from './reportSummary';

const ink = '#192C40';
const muted = '#587080';
const teal = '#087C70';
const colors = ['#087C70', '#365E9D', '#C07930', '#7D668C', '#66837E', '#767676'];

export function buildExecutiveReport(investigation: ServerInvestigation, exportedAt: Date, originals: { receipt: ForensicArtifact; verified: boolean }[], freshnessHours: number) {
  const { document: report, revision } = investigation;
  const pdf = new jsPDF({ format: 'a4', unit: 'pt', compress: true });
  const width = pdf.internal.pageSize.getWidth();
  const height = pdf.internal.pageSize.getHeight();
  const left = 42;
  const area = width - left * 2;
  const events = report.timeline.map((event, index) => ({ ...event, ref: 'E' + (index + 1) }));
  const groups = preliminaryActivity(events);
  const summary = serverReportSummary(report);
  const sources = new Map<string, number>();
  for (const event of events) sources.set(event.source, (sources.get(event.source) ?? 0) + 1);
  const sourceEntries = [...sources.entries()].sort((a, b) => b[1] - a[1]);
  let pageTitle = 'Executive overview';
  let y = 92;

  function header(title: string) {
    pageTitle = title;
    pdf.setFillColor('#14273B').rect(0, 0, width, 68, 'F');
    pdf.setTextColor('#A4E4D8').setFont('helvetica', 'bold').setFontSize(9).text('CONTROL ONE  /  SECURITY OPERATIONS', left, 24);
    pdf.setTextColor('#FFFFFF').setFontSize(19).text(title, left, 49);
    y = 92;
  }
  function space(points: number) {
    if (y + points > height - 48) { pdf.addPage(); header(pageTitle + ' - continued'); }
  }
  function section(title: string) {
    space(34);
    pdf.setTextColor(ink).setFont('helvetica', 'bold').setFontSize(12).text(title, left, y);
    y += 18;
  }
  function text(value: string, x: number, top: number, maxWidth: number, size = 9, color = ink) {
    pdf.setTextColor(color).setFont('helvetica', 'normal').setFontSize(size);
    const lines: string[] = pdf.splitTextToSize(value, maxWidth);
    pdf.text(lines, x, top, { lineHeightFactor: 1.3 });
    return lines.length * size * 1.3;
  }
  function block(value: string) {
    pdf.setFont('helvetica', 'normal').setFontSize(9);
    const lines: string[] = pdf.splitTextToSize(value, area);
    space(lines.length * 12 + 12);
    y += text(value, left, y, area) + 10;
  }
  function sourceName(value: string) {
    return value.replace(/^Telemetry logs?\s*\/\s*/i, '').replace(/^Microsoft-Windows-/i, '');
  }
  function footer() {
    for (let page = 1; page <= pdf.getNumberOfPages(); page++) {
      pdf.setPage(page).setTextColor(muted).setFont('helvetica', 'normal').setFontSize(8);
      pdf.text('Control One  |  ' + report.server + '  |  ' + report.state, left, height - 23);
      pdf.text('Page ' + page + ' of ' + pdf.getNumberOfPages(), width - left, height - 23, { align: 'right' });
    }
  }

  pdf.setProperties({ title: 'Executive Security Report', author: 'Control One' });
  header('Executive security report');
  pdf.setTextColor(teal).setFont('helvetica', 'bold').setFontSize(12).text(report.title || report.server, left, y);
  pdf.setTextColor(muted).setFont('helvetica', 'normal').setFontSize(9).text(report.state.toUpperCase() + '  /  REVISION ' + revision, width - left, y, { align: 'right' });
  y += 15;
  y += text((report.title ? report.server + '  |  ' : '') + (report.os || 'Operating system undetermined'), left, y, area) + 4;
  y += text('Investigation period  ' + reportTime(report.start) + '  to  ' + reportTime(report.end) + '\nReport exported  ' + reportTime(exportedAt.toISOString()), left, y, area, 8.5, muted) + 15;
  const cards = [['Telemetry events', events.length], ['Inventory records', report.inventory.length], ['Total evidence', events.length + report.inventory.length], ['Analyst cited', report.evidence_ids?.length ?? 0]] as const;
  const cardWidth = (area - 18) / 4;
  space(68);
  cards.forEach(([label, value], index) => {
    const x = left + index * (cardWidth + 6);
    pdf.setFillColor('#EDF5F4').roundedRect(x, y - 8, cardWidth, 54, 4, 4, 'F');
    pdf.setTextColor(ink).setFont('helvetica', 'bold').setFontSize(18).text(String(value), x + 9, y + 13);
    pdf.setTextColor(muted).setFont('helvetica', 'normal').setFontSize(8).text(label, x + 9, y + 33);
  });
  y += 62;
  section('Executive summary');
  block('Selected investigation window: ' + summary.duration + '. This is the evidence period, not analyst working time.\nRetained activity span: ' + summary.span + '\n' + summary.continuity + '\n' + summary.geography);
  if (events.some(event => event.origin?.source === 'dbip-lite')) {
    space(20);
    pdf.setFont('helvetica', 'normal').setFontSize(9).setTextColor(teal);
    pdf.textWithLink('IP Geolocation by DB-IP', left, y, { url: 'https://db-ip.com' });
    y += 20;
  }
  section('Analyst conclusion');
  block(report.findings?.trim() || 'No analyst conclusion has been recorded. The investigation outcome is undetermined.');
  section('Security activity distribution');
  if (!groups.length) block('No retained events are available for this period.');
  else {
    block('Counts are based on retained event descriptions and await analyst validation.');
    const ranked = [...groups].sort((a, b) => b.records.length - a.records.length);
    const shown = ranked.slice(0, 5);
    const remaining = ranked.slice(5).reduce((sum, group) => sum + group.records.length, 0);
    const rows = shown.map((group) => ({ label: group.category, count: group.records.length }));
    if (remaining) rows.push({ label: 'Other retained activity', count: remaining });
    for (const row of rows) {
      space(24);
      pdf.setTextColor(ink).setFont('helvetica', 'normal').setFontSize(8.5).text(row.label, left, y);
      const barX = left + 218;
      pdf.setFillColor('#E4ECEB').roundedRect(barX, y - 7, 180, 8, 2, 2, 'F');
      pdf.setFillColor(teal).roundedRect(barX, y - 7, 180 * row.count / events.length, 8, 2, 2, 'F');
      pdf.setTextColor(ink).setFont('helvetica', 'bold').text(String(row.count), width - left, y, { align: 'right' });
      y += 21;
    }
    y += 5;
  }
  section('Risk assessment and outcome');
  const assessment = report.assessment;
  block(assessment
    ? 'Disposition ' + assessmentLabel(assessment.disposition) + '  |  Severity ' + assessmentLabel(assessment.severity) + '  |  Confidence ' + assessmentLabel(assessment.confidence) + (assessment.impact ? '\nImpact ' + assessment.impact : '')
    : 'Risk assessment has not been recorded. Severity, impact and confidence remain undetermined.');

  pdf.addPage();
  header('Security activity and assurance');
  const visualTop = y;
  section('Telemetry sources');
  if (!sourceEntries.length) block('No retained telemetry sources in this snapshot.');
  else {
    const splitColumns = groups.length > 0 && groups.length <= 14 && sourceEntries.length <= 4;
    const legendWidth = splitColumns ? area * 0.54 - 125 : area - 140;
    const maxLegendLines = sourceEntries.reduce((sum, [source]) => sum + Math.max(1, pdf.splitTextToSize(sourceName(source), legendWidth).length), 0);
    space(Math.max(138, maxLegendLines * 15 + 20));
    const cx = left + 54, cy = y + 48, radius = 38;
    let start = -Math.PI / 2;
    sourceEntries.forEach(([, count], index) => {
      const sweep = Math.PI * 2 * count / events.length;
      const steps = Math.max(1, Math.ceil(sweep * 18));
      pdf.setDrawColor(colors[index % colors.length]).setLineWidth(12).setLineCap('butt');
      for (let i = 0; i < steps; i++) {
        const a = start + sweep * i / steps, b = start + sweep * (i + 1) / steps;
        pdf.line(cx + radius * Math.cos(a), cy + radius * Math.sin(a), cx + radius * Math.cos(b), cy + radius * Math.sin(b));
      }
      start += sweep;
    });
    pdf.setTextColor(ink).setFont('helvetica', 'bold').setFontSize(14).text(String(events.length), cx, cy + 4, { align: 'center' });
    let legendY = y + 8;
    sourceEntries.forEach(([source, count], index) => {
      pdf.setFillColor(colors[index % colors.length]).rect(left + 118, legendY - 6, 7, 7, 'F');
      legendY += Math.max(15, text(sourceName(source) + '  (' + count + ')', left + 132, legendY, legendWidth, 8.5) + 5);
    });
    y += Math.max(120, legendY - y + 10);
  }
  const sourceBottom = y;
  if (groups.length && sourceEntries.length && groups.length <= 14 && sourceEntries.length <= 4) {
    const timelineX = left + area * 0.54;
    let timelineY = visualTop;
    pdf.setTextColor(ink).setFont('helvetica', 'bold').setFontSize(12).text('Activity timeline', timelineX, timelineY);
    timelineY += 18;
    const display = groups.length <= 5 ? groups : [...groups.slice(0, 3), ...groups.slice(-2)];
    for (const group of display) {
      pdf.setDrawColor('#9ECFC5').setLineWidth(1).line(timelineX + 4, timelineY - 6, timelineX + 4, timelineY + 17);
      pdf.setFillColor(teal).circle(timelineX + 4, timelineY - 2, 3, 'F');
      pdf.setTextColor(ink).setFont('helvetica', 'bold').setFontSize(8);
      const labels: string[] = pdf.splitTextToSize(group.category + ' / ' + group.records.length, area * 0.46 - 18);
      pdf.text(labels, timelineX + 14, timelineY);
      timelineY += labels.length * 10;
      pdf.setTextColor(muted).setFont('helvetica', 'normal').setFontSize(7.5).text(group.records[0].observed_at.replace('T', ' ').replace('Z', ' UTC'), timelineX + 14, timelineY);
      timelineY += 17;
    }
    y = Math.max(sourceBottom, timelineY + 3);
    if (groups.length > display.length) block('Additional activity appears in the detailed reports. Timing alone does not establish causality.');
  } else {
  section('Activity timeline');
  if (!groups.length) block('No retained activity was found.');
  else {
    const display = groups.length <= 5 ? groups : [...groups.slice(0, 3), ...groups.slice(-2)];
    for (const group of display) {
      space(31);
      pdf.setDrawColor('#9ECFC5').setLineWidth(1).line(left + 5, y - 6, left + 5, y + 19);
      pdf.setFillColor(teal).circle(left + 5, y - 2, 3, 'F');
      pdf.setTextColor(ink).setFont('helvetica', 'bold').setFontSize(8.5).text(group.category + '  /  ' + group.records.length, left + 17, y);
      pdf.setTextColor(muted).setFont('helvetica', 'normal').setFontSize(8).text(group.records[0].observed_at + ' UTC', left + 17, y + 12);
      y += 27;
    }
    if (groups.length > display.length) block('Additional activity groups are available in the detailed reports. Timing alone does not establish causality.');
  }
  }
  section('Evidence assurance');
  const verified = originals.filter((item) => item.verified).length;
  const totalEvidence = events.length + report.inventory.length;
  const preserved = new Set(originals.map((item) => item.receipt.evidence_id).filter(Boolean)).size;
  if (totalEvidence) {
    space(34);
    pdf.setTextColor(muted).setFont('helvetica', 'normal').setFontSize(8.5).text('Preserved evidence', left, y);
    pdf.text(preserved + ' of ' + totalEvidence, width - left, y, { align: 'right' });
    y += 6;
    pdf.setFillColor('#E4ECEB').roundedRect(left, y, area, 7, 2, 2, 'F');
    if (preserved) pdf.setFillColor(teal).roundedRect(left, y, area * Math.min(preserved / totalEvidence, 1), 7, 2, 2, 'F');
    y += 21;
  }
  block('Snapshot records ' + (events.length + report.inventory.length) + '  |  Preserved XML artifacts ' + originals.length + '  |  Stored artifacts verified ' + verified + '\nAuthenticity before preservation is undetermined. PDF integrity requires its separate export receipt.');
  section('Collection limitations and freshness');
  const gaps = report.collector_gaps?.map((gap) => gap.name + ' ' + gap.state + (gap.backoff_reason ? ' (' + gap.backoff_reason + ')' : '')).join('; ');
  const newest = report.inventory.map((item) => item.observed_at).sort().at(-1);
  const age = newest ? (Date.parse(report.captured_at) - Date.parse(newest)) / 3_600_000 : NaN;
  block((gaps || (report.collector_state_available ? 'No collector gaps were reported.' : 'Collector status unavailable.')) +
    '\n' + (Number.isFinite(age) && age >= 0 ? 'Latest inventory observation was ' + Math.floor(age) + ' hours old at capture (' + (age > freshnessHours ? 'stale' : 'within threshold') + ').' : 'Inventory freshness is undetermined.'));
  const logQueue = (report.coverage ?? []).find((item) => item.source === 'Agent log delivery queue');
  if (logQueue?.note) block(logQueue.note);
  section('Recommended actions');
  block(assessment?.next_action || 'Review the supporting evidence and collection limitations, then record and submit analyst findings for review.');
  block('See the SOC Investigation Report and Full Forensic Evidence Report for supporting records and technical detail.');
  footer();
  return pdf.output('blob');
}
