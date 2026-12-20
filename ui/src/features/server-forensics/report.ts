import { jsPDF } from 'jspdf';
import { assessmentLabel, forensicReportModes, type ForensicArtifact, type ForensicReportMode, type ServerEvidence, type ServerInvestigation } from './types';
import { windowsEventLabel, type PreservedWindowsEvent } from './windowsEvidence';
import { preliminaryActivity, reportSourceLabel } from './preliminaryEvidence';
import { buildExecutiveReport } from './executiveReport';
import { reportTime, serverReportSummary } from './reportSummary';

function printable(value: string) {
  return value.replace(/[^\u0020-\u007E\u00A0-\u00FF\r\n\t]/gu, (char) => '[U+' + char.codePointAt(0)?.toString(16).toUpperCase() + ']').replaceAll('\t', '    ');
}

export function buildServerForensicsPDF(investigation: ServerInvestigation, exportedAt: Date, options: {
  mode?: ForensicReportMode;
  freshnessHours?: number;
  originals?: { receipt: ForensicArtifact; event?: PreservedWindowsEvent; verified: boolean }[];
} = {}) {
  const { document: report, revision } = investigation;
  const { mode = 'soc', freshnessHours = 168, originals = [] } = options;
  if (mode === 'executive') return buildExecutiveReport(investigation, exportedAt, originals, freshnessHours);
  const pdf = new jsPDF({ format: 'a4', unit: 'pt', compress: true });
  const width = pdf.internal.pageSize.getWidth();
  const height = pdf.internal.pageSize.getHeight();
  const margin = 44;
  let y = 0;
  let chapter = mode === 'soc' ? 'SOC investigation' : 'Forensic evidence';
  const anchors = new Map<string, { pageNumber: number; top: number }>();
  const links: { page: number; x: number; y: number; width: number; destination: string }[] = [];
  const contentsPages: { page: number; y: number; destination: string }[] = [];
  const cited = new Set(report.evidence_ids);
  const timeline = report.timeline.map((record, index) => ({ ...record, ref: 'E' + (index + 1) }));
  const inventory = report.inventory.map((record, index) => ({ ...record, ref: 'S' + (index + 1) }));
  const evidence = [...timeline, ...inventory];
  const activity = preliminaryActivity(timeline);
  const summary = serverReportSummary(report);
  const originalByEvidence = new Map(originals.map((item) => [item.receipt.evidence_id, item]));

  function header() {
    pdf.setFillColor('#152237').rect(0, 0, width, 87, 'F');
    pdf.setFont('helvetica', 'bold').setFontSize(10).setTextColor('#A9E4D9');
    pdf.text('CONTROL ONE  /  SECURITY OPERATIONS', margin, 30);
    pdf.setFontSize(22).setTextColor('#FFFFFF');
    pdf.text(chapter, margin, 61);
    y = 114;
  }

  function ensureSpace(points: number) {
    if (y + points > height - 45) {
      pdf.addPage();
      header();
    }
  }

  function startChapter(title: string) {
    chapter = title;
    ensureSpace(100);
    anchors.set(title, { pageNumber: pdf.getNumberOfPages(), top: y - 14 });
    pdf.outline.add(null, title, { pageNumber: pdf.getNumberOfPages() });
    write(title, true);
  }

  function write(value: string, heading = false) {
    const font = heading ? 'bold' : 'normal';
    const size = heading ? 13 : 10;
    pdf.setFont('helvetica', font).setFontSize(size);
    const lines: string[] = pdf.splitTextToSize(printable(value), width - margin * 2);
    if (heading) ensureSpace(35);
    for (const line of lines) {
      ensureSpace(15);
      pdf.setFont('helvetica', font).setFontSize(size).setTextColor(heading ? '#08665C' : '#1E2D43');
      pdf.text(line, margin, y);
      y += 15;
    }
    y += heading ? 5 : 7;
  }

  function textLink(label: string, destination: string) {
    ensureSpace(18);
    pdf.setFont('helvetica', 'bold').setFontSize(9).setTextColor('#08665C');
    pdf.text(label, margin, y);
    links.push({ page: pdf.getNumberOfPages(), x: margin, y: y - 10, width: pdf.getTextWidth(label), destination });
    if (['SOC review', 'Evidence assurance', 'Evidence overview', 'Evidence index', 'Evidence appendix'].includes(destination)) {
      contentsPages.push({ page: pdf.getNumberOfPages(), y, destination });
    }
    y += 16;
  }

  function table(headers: string[], columns: number[], rows: string[][], destinations?: string[]) {
    const offsets = columns.map((_, index) => margin + columns.slice(0, index).reduce((sum, size) => sum + size, 0));
    const compactIndex = headers.includes('Finding / validation');
    const lineHeight = compactIndex ? 11 : 12;
    const rowPadding = compactIndex ? 8 : 12;
    function tableHeader() {
      pdf.setFillColor('#E5F2EF').rect(margin, y, width - margin * 2, 24, 'F');
      pdf.setFont('helvetica', 'bold').setFontSize(9).setTextColor('#153D46');
      headers.forEach((label, index) => pdf.text(label, offsets[index] + 7, y + 15));
      y += 24;
    }
    ensureSpace(45);
    tableHeader();
    for (const [rowIndex, row] of rows.entries()) {
      pdf.setFont('helvetica', 'normal').setFontSize(9);
      const lines = row.map((cell, index): string[] => pdf.splitTextToSize(printable(cell), columns[index] - 14));
      const totalLines = Math.max(...lines.map((cell) => cell.length));
      const target = destinations?.[rowIndex];
      for (let offset = 0; offset < totalLines;) {
        // Leave unusually long rows splittable, and keep ordinary index rows together.
        const needed = Math.min(totalLines - offset, 6) * lineHeight + rowPadding;
        if (y + needed > height - 45) {
          pdf.addPage();
          header();
          tableHeader();
        }
        const count = Math.min(totalLines - offset, Math.floor((height - 45 - y - rowPadding) / lineHeight));
        if (!offset && target) {
          anchors.set('index-' + row[0], { pageNumber: pdf.getNumberOfPages(), top: y });
          links.push({ page: pdf.getNumberOfPages(), x: margin, y, width: columns[0], destination: target });
        }
        pdf.setFont('helvetica', 'normal').setFontSize(9).setTextColor('#1E2D43');
        lines.forEach((cell, index) => {
          const part = offset && index === 0 ? [row[0]] : cell.slice(offset, offset + count);
          if (part.length) pdf.text(part, offsets[index] + 7, y + 13, { lineHeightFactor: 1.33 });
        });
        y += count * lineHeight + rowPadding;
        offset += count;
        pdf.setDrawColor('#D7E3E6').line(margin, y, width - margin, y);
      }
    }
    y += 12;
  }

  function writeEvidenceRecord(record: ServerEvidence & { ref: string }, cited: boolean) {
    const cardWidth = width - margin * 2;
    const inset = 12;
    const lineHeight = 11;
    const bottom = height - 53;
    pdf.setFont('helvetica', 'normal').setFontSize(8.5);
    const sourceLines: string[] = pdf.splitTextToSize(printable(record.source), cardWidth - 2 * inset);
    const source = sourceLines.length > 3 ? [...sourceLines.slice(0, 2), 'Full source in record text below'] : sourceLines;
    const headerHeight = 58 + (source.length - 1) * lineHeight;
    pdf.setFont('courier', 'normal').setFontSize(8.5);
    const original = originalByEvidence.get(record.id);
    const identity = original?.event?.identity ?? record.windows;
    const metadata = [
      'Native event ID: ' + (identity?.event_id || 'Unavailable'),
      'Native record ID: ' + (identity?.record_id || 'Unavailable'),
      identity?.provider && 'Provider: ' + identity.provider,
      identity?.channel && 'Channel: ' + identity.channel,
      identity?.computer && 'Source computer: ' + identity.computer,
      identity?.timestamp && 'Source timestamp: ' + identity.timestamp,
    ].filter(Boolean);
    const grouped = Object.entries(original?.event?.groups ?? {}).map(([group, lines]) => group + '\n' + lines.join('\n'));
    const socket = record.socket;
    const limitations = record.message_retained === false
      ? 'Collection policy omitted the original message.'
      : record.excerpt_truncated || record.summary.endsWith(' [excerpt truncated]')
        ? 'The investigation snapshot contains a capture-time excerpt. Full message availability depends on source retention.'
        : 'Saved investigation text. Native source bytes require a preservation receipt.';
    const recordText = [
      sourceLines.length > 3 ? record.source : '',
      record.ref.startsWith('E') ? 'Source metadata\n' + metadata.join('\n') : '',
      socket ? 'Process and socket\nProcess: ' + socket.process + '\nPID: ' + (socket.pid || 'Unavailable') +
        '\nExecutable path: ' + (socket.path || 'Unavailable') + '\nLocal address: ' + (socket.local_address || 'Unavailable') +
        '\nPort: ' + socket.port + '\nReported classification: ' + (socket.classification || 'Unclassified') : '',
      ...grouped,
      'Saved snapshot excerpt\n' + record.summary, limitations,
    ].filter(Boolean).join('\n\n');
    const lines: string[] = pdf.splitTextToSize(printable(recordText), cardWidth - 2 * inset);

    let offset = 0;
    while (offset < lines.length) {
      const minimum = Math.min(lines.length - offset, 5);
      if (y + headerHeight + minimum * lineHeight + inset > bottom) {
        pdf.addPage();
        header();
      }
      const count = Math.min(lines.length - offset, Math.floor((bottom - y - headerHeight - inset) / lineHeight));
      const cardHeight = headerHeight + count * lineHeight + inset;
      const top = y;
      if (!offset) anchors.set(record.ref, { pageNumber: pdf.getNumberOfPages(), top });
      pdf.setFillColor('#F7FAFC').setDrawColor('#D8E4E8');
      pdf.roundedRect(margin, top, cardWidth, cardHeight, 5, 5, 'FD');
      pdf.setFillColor(cited ? '#08766B' : '#587A8D').rect(margin, top + 6, 3, cardHeight - 12, 'F');

      pdf.setFont('helvetica', 'bold').setFontSize(10).setTextColor('#153D46');
      const label = record.ref + (offset ? ' - continued' : '') + (cited ? '  |  Related finding F001' : '');
      pdf.text(label, margin + inset, top + 16);
      if (cited) links.push({ page: pdf.getNumberOfPages(), x: margin + inset, y: top + 5, width: pdf.getTextWidth(label), destination: 'F001' });
      pdf.setFont('helvetica', 'normal').setFontSize(8.5).setTextColor('#435A70');
      pdf.text(source, margin + inset, top + 29, { lineHeightFactor: lineHeight / 8.5 });
      pdf.text('Observed (UTC) ' + record.observed_at, margin + inset, top + headerHeight - 18);
      pdf.text('Record ' + printable(record.id), margin + inset, top + headerHeight - 7);
      pdf.setDrawColor('#D8E4E8').line(margin + inset, top + headerHeight, width - margin - inset, top + headerHeight);
      pdf.setFont('courier', 'normal').setFontSize(8.5).setTextColor('#203447');
      pdf.text(lines.slice(offset, offset + count), margin + inset, top + headerHeight + 11, { lineHeightFactor: lineHeight / 8.5 });
      offset += count;
      y += cardHeight + 8;
    }
  }

  // A paired panel keeps the opening overview scannable without truncating findings.
  function pairedPanels(leftTitle: string, leftText: string, rightTitle: string, rightText: string) {
    const gap = 12;
    const panelWidth = (width - margin * 2 - gap) / 2;
    pdf.setFont('helvetica', 'normal').setFontSize(9);
    const leftLines: string[] = pdf.splitTextToSize(printable(leftText), panelWidth - 24);
    const rightLines: string[] = pdf.splitTextToSize(printable(rightText), panelWidth - 24);
    // Long findings remain complete in the dedicated review section.
    const maxLines = 8;
    const panelHeight = 42 + Math.min(maxLines, Math.max(leftLines.length, rightLines.length)) * 12;
    ensureSpace(panelHeight + 16);
    [leftTitle, rightTitle].forEach((title, index) => {
      const x = margin + index * (panelWidth + gap);
      pdf.setFillColor('#F2F7F7').setDrawColor('#DCE9E7').roundedRect(x, y, panelWidth, panelHeight, 5, 5, 'FD');
      pdf.setFont('helvetica', 'bold').setFontSize(10).setTextColor('#08665C').text(title, x + 12, y + 19);
      const lines = index ? rightLines : leftLines;
      const visible = lines.slice(0, maxLines);
      if (lines.length > maxLines) visible[maxLines - 1] = 'Continued in SOC review.';
      pdf.setFont('helvetica', 'normal').setFontSize(9).setTextColor('#1E2D43').text(visible, x + 12, y + 36, { lineHeightFactor: 1.33 });
    });
    y += panelHeight + 15;
  }

  pdf.setProperties({ title: forensicReportModes[mode], author: 'Control One' });
  header();
  pdf.outline.add(null, chapter, { pageNumber: 1 });
  write(report.title || forensicReportModes[mode], true);
  write(report.server + ' | ' + (report.os || 'OS undetermined') + '\nStatus ' + report.state + ' / Revision ' + revision + '\nInvestigation period: ' + reportTime(report.start) + ' to ' + reportTime(report.end) + '\nEvidence captured: ' + reportTime(report.captured_at) + ' / Report exported: ' + reportTime(exportedAt.toISOString()));
  const metrics = [
    ['Events included', String(report.timeline.length)],
    ['Inventory records', String(report.inventory.length)],
    ['Total evidence', String(evidence.length)],
    ['Cited records', String(report.evidence_ids?.length ?? 0)],
  ];
  ensureSpace(68);
  const metricWidth = (width - margin * 2 - 24) / 4;
  metrics.forEach(([label, value], index) => {
    const x = margin + index * (metricWidth + 8);
    pdf.setFillColor('#EDF5F4').roundedRect(x, y - 10, metricWidth, 54, 4, 4, 'F');
    pdf.setFont('helvetica', 'bold').setFontSize(17).setTextColor('#153D46').text(value, x + 10, y + 9);
    pdf.setFont('helvetica', 'normal').setFontSize(9).setTextColor('#435A70').text(label, x + 10, y + 29);
  });
  y += 60;
  write('Executive summary', true);
  write('Investigation window: ' + summary.duration + ' (' + reportTime(report.start) + ' to ' + reportTime(report.end) + '). This is the selected evidence period, not the elapsed time spent investigating.\n' +
    'Server statistics: ' + timeline.length + ' historical events and ' + inventory.length + ' current inventory records included; ' + (report.evidence_ids?.length ?? 0) + ' records cited.\n' +
    'Retained activity span: ' + summary.span + '\n' + summary.continuity + '\n' + summary.geography);
  if (timeline.some(event => event.origin?.source === 'dbip-lite')) {
    ensureSpace(20);
    pdf.setFont('helvetica', 'normal').setFontSize(9).setTextColor('#08665C');
    pdf.textWithLink('IP Geolocation by DB-IP', margin, y, { url: 'https://db-ip.com' });
    y += 20;
  }
  const findings = report.findings?.trim();
  const findingPreview = findings?.replace(/\s+/g, ' ').trim() ?? '';
  const assessment = report.assessment;
  const assessmentText = assessment
    ? 'Disposition ' + assessmentLabel(assessment.disposition) + ' / Severity ' + assessmentLabel(assessment.severity) + ' / Confidence ' + assessmentLabel(assessment.confidence)
    : 'A structured risk assessment was not recorded for this revision.';
  pairedPanels(mode === 'soc' ? 'Analyst findings' : 'Investigation conclusion',
    findingPreview || 'An analyst has not recorded a conclusion. Investigation outcome is undetermined.',
    mode === 'soc' ? 'Risk and next action' : 'Evidence assurance',
    mode === 'soc' ? assessmentText + '\n' + (assessment?.next_action || 'Next action not recorded.')
      : evidence.length + ' snapshot records. ' + originals.length + ' preserved artifacts; ' + originals.filter((item) => item.verified).length + ' verified for this export. Source authenticity before preservation is undetermined.');
  if (mode === 'full') write(assessmentText);
  write('Next actions', true);
  write(assessment?.next_action
    ? assessment.next_action
    : findings
    ? 'Review the cited records and collection limitations before deciding whether investigation or escalation is required.'
    : 'Review the timeline and validate which services are expected on this asset. Record findings and cite supporting evidence before submitting for supervisor review.');
  if (assessment?.impact) write('Business impact: ' + assessment.impact);
  write('Preliminary observations', true);
  write('Automated summaries of retained record descriptions. Analyst validation and causal relationships are undetermined.');
  if (!activity.length) write('No retained activity in this snapshot.');
  if (activity.length) table(['Activity / source', 'Records', 'Evidence references'], [245, 54, width - margin * 2 - 299],
    activity.map((group) => [group.category + '\n' + reportSourceLabel(group.source), String(group.records.length),
      group.records.map((record) => record.ref).join(', ')]));
  if (timeline.length) {
    const bySource = new Map<string, number>();
    for (const record of timeline) bySource.set(record.source, (bySource.get(record.source) ?? 0) + 1);
    write('Events by source', true);
    for (const [source, count] of bySource) {
      ensureSpace(34);
      pdf.setFont('helvetica', 'normal').setFontSize(9).setTextColor('#1E2D43');
      pdf.text(printable(source + '  ' + count), margin, y);
      y += 6;
      pdf.setFillColor('#E2ECEB').rect(margin, y, 200, 6, 'F');
      pdf.setFillColor('#147F73').rect(margin, y, 200 * count / timeline.length, 6, 'F');
      y += 20;
    }
  }
  if (report.collector_gaps?.length) {
    write('Collection limitations', true);
    write(report.collector_gaps.map((gap) => gap.name + ' / ' + gap.state + (gap.backoff_reason ? ' / ' + gap.backoff_reason : '')).join('\n'));
  }
  write('Contents', true);
  for (const section of ['SOC review', 'Evidence assurance', 'Evidence overview', 'Evidence index', ...((mode === 'full' || cited.size) ? ['Evidence appendix'] : [])]) textLink(section, section);

  {
  startChapter('SOC review');
  write('Analyst findings and supervisor review', true);
  write('Status ' + report.state + '\nAnalyst ' + report.analyst);
  if (findings) {
    ensureSpace(40);
    anchors.set('F001', { pageNumber: pdf.getNumberOfPages(), top: y - 13 });
    write('F001 - Analyst findings', true);
  }
  write(findings || 'Findings undetermined.');
  if (assessment) {
    write('Recorded assessment', true);
    write('Disposition ' + assessmentLabel(assessment.disposition) + '\nSeverity ' + assessmentLabel(assessment.severity) + '\nConfidence ' + assessmentLabel(assessment.confidence) + '\nBusiness impact ' + (assessment.impact || 'Undetermined') + '\nNext action ' + (assessment.next_action || 'Unrecorded'));
  }
  if (cited.size) {
    write('Cited records', true);
    evidence.filter((record) => cited.has(record.id)).forEach((record) => textLink(record.ref + ' / ' + record.id, record.ref));
  }
  for (const review of report.reviews ?? []) {
    write(review.action + ' / ' + review.at + '\nSupervisor ' + review.reviewer + ' / Reviewed revision ' + review.reviewed_revision + (review.note ? '\n' + review.note : ''));
  }

  write('Evidence coverage', true);
  const hasCoverageDetails = report.coverage.some((item) => item.included != null);
  if (hasCoverageDetails) write('Retention dates are within the selected window for historical sources. Time between records does not establish a collection outage.');
  for (const item of report.coverage) {
    const lines = [reportSourceLabel(item.source) + ' / ' + item.state];
    if (item.included != null) lines.push(item.included + (item.retained == null ? '' : ' of ' + item.retained) + ' included in report');
    if (item.earliest) lines.push('Earliest retained (UTC) ' + item.earliest);
    if (item.latest) lines.push('Latest retained (UTC) ' + item.latest);
    if (item.note) lines.push(item.note);
    write(lines.join('\n'));
  }
  if (hasCoverageDetails) {
    write('Known collection gaps', true);
    if (report.last_agent_heartbeat) write('Last agent heartbeat at capture (UTC) ' + report.last_agent_heartbeat);
    for (const gap of report.collector_gaps ?? []) {
      write(gap.name + ' / ' + gap.state + (gap.backoff_reason ? ' / ' + gap.backoff_reason : ''));
    }
    if (!report.collector_gaps?.length) write(report.collector_state_available ? 'No disabled, stopped, or unsupported collectors were reported.' : 'Collector status was unavailable.');
    write('These are the latest reported collector states. Start and end times of historical outages are unknown.');
  }
  }

  startChapter('Evidence assurance');
  write('Scope of verification', true);
  write('Source authenticity before preservation is undetermined. A checked receipt verifies the stored artifact bytes. A receipt for this PDF is issued separately when exported with custody.');
  const preservedEvidence = new Set(originals.map((item) => item.receipt.evidence_id).filter(Boolean));
  const verifiedEvidence = new Set(originals.filter((item) => item.verified).map((item) => item.receipt.evidence_id).filter(Boolean));
  const nativeIDs = timeline.filter((record) => record.windows?.event_id || originalByEvidence.get(record.id)?.event?.identity.event_id).length;
  write('Evidence records ' + evidence.length + ' / Preserved native artifacts ' + originals.length +
    ' / Verified stored artifacts ' + originals.filter((item) => item.verified).length +
    ' / Unverified artifacts ' + originals.filter((item) => !item.verified).length +
    '\nSnapshot-only records ' + evidence.filter((record) => !preservedEvidence.has(record.id)).length +
    ' / Records with verified preserved XML ' + evidence.filter((record) => verifiedEvidence.has(record.id)).length +
    ' / Historical events with native Event ID ' + nativeIDs + ' of ' + timeline.length);
  const truncated = evidence.filter((record) => record.excerpt_truncated || record.message_retained === false).length;
  write('Records with known omitted or truncated snapshot text ' + truncated + '. Records with unspecified collection policy may have additional omissions.');
  write('Executable hashes and signatures are unavailable in this snapshot.');
  if (!originals.length) write('No preserved originals were verified for this export.');
  for (const item of originals) {
    const ref = evidence.find((record) => record.id === item.receipt.evidence_id)?.ref;
    write([ref || 'Preserved Windows event', item.verified ? 'Stored bytes verified' : 'Verification unavailable or failed',
      'Custody receipt ' + item.receipt.id + ' / revision ' + item.receipt.revision,
      'Preserved (UTC) ' + item.receipt.captured_at + ' / Actor ' + item.receipt.actor_id,
      'SHA-256 ' + item.receipt.sha256].join('\n'));
  }

  {
  startChapter('Evidence overview');
  write('Historical event timeline', true);
  if (timeline.length) {
    const highlights = timeline.filter((entry, index) => index < 8 || cited.has(entry.id));
    write('Newest eight events and any additional cited records, shown in chronological order. Correlation results were not recorded.');
    for (const record of [...highlights].reverse()) {
      const title = record.summary.trim().split(/\r?\n/, 1)[0].slice(0, 145);
      pdf.setFont('helvetica', 'bold').setFontSize(9);
      const titleLines: string[] = pdf.splitTextToSize(printable(title), width - margin * 2 - 34);
      const needed = titleLines.length * 12 + 34;
      ensureSpace(needed);
      pdf.setDrawColor('#9ECFC5').setLineWidth(1).line(margin + 5, y - 8, margin + 5, y + needed - 14);
      pdf.setFillColor('#087C70').circle(margin + 5, y - 4, 3, 'F');
      pdf.setTextColor('#153D46').setFont('helvetica', 'bold').setFontSize(9);
      pdf.text(titleLines, margin + 18, y);
      y += titleLines.length * 12;
      pdf.setTextColor('#526079').setFont('helvetica', 'normal').setFontSize(8);
      pdf.text(printable(record.observed_at + '  /  ' + record.ref + (cited.has(record.id) ? ' *' : '')), margin + 18, y);
      y += 20;
    }
    if (highlights.some((record) => cited.has(record.id))) write('* Referenced by F001.');
  } else write('No retained events in this snapshot.');

  write('Network Socket and Process Inventory', true);
  if (inventory.length) {
    const dates = inventory.map((record) => record.observed_at).sort();
    const newest = dates[dates.length - 1];
    const age = (Date.parse(report.captured_at) - Date.parse(newest)) / 3_600_000;
    const within = inventory.filter((record) => Date.parse(record.observed_at) >= Date.parse(report.start) && Date.parse(record.observed_at) <= Date.parse(report.end)).length;
    write('Observed range (UTC) ' + dates[0] + ' to ' + newest + '\n' + within + ' of ' + inventory.length + ' observations fall within the investigation window.');
    write('Freshness threshold at investigation capture: ' + freshnessHours + ' hours. Latest observation: ' +
      (Number.isFinite(age) && age >= 0 ? Math.floor(age) + ' hours old (' + (age > freshnessHours ? 'stale' : 'within threshold') + ').' : 'age undetermined.'));
    write('These are reported listening process-port associations. Protocol, remote endpoint, and external reachability are not established by these records.');
    table(['Ref', 'Process / PID', 'Local socket', 'Reported classification'], [44, 178, 126, width - margin * 2 - 348],
      inventory.map((record) => {
        const service = /^(.*) \(([^()]*)\), port (\d+)$/.exec(record.summary);
        const socket = record.socket;
        return [record.ref, (socket?.process || service?.[1] || record.summary) + (socket?.pid ? '\nPID ' + socket.pid : ''),
          socket?.local_address ? socket.local_address + '\nPort ' + socket.port : service?.[3] || 'Unavailable',
          socket?.classification || service?.[2] || 'Unclassified'];
      }));
  } else write('No service observations in this snapshot.');

  startChapter('Evidence index');
  write('Asset ' + report.server + '. Descriptions are shortened here for navigation. ' +
    (mode === 'full' ? 'Full snapshot details follow in the evidence appendix.' : 'Full snapshot details are available in the Full Forensic Evidence Report.'));
  const detailed = mode === 'full' ? evidence : evidence.filter((record) => cited.has(record.id));
  const detailedRefs = new Set(detailed.map((record) => record.ref));
  table(['Ref', 'Source and description', 'Observed (UTC)', 'Finding / validation'], [42, 193, 167, width - margin * 2 - 402],
    evidence.map((record) => {
      const original = originalByEvidence.get(record.id);
      const eventID = original?.event?.identity.event_id ?? record.windows?.event_id;
      const description = windowsEventLabel(original?.event?.identity ?? record.windows)
        ?? record.summary.trim().split(/\r?\n/, 1)[0].slice(0, 110);
      return [record.ref, [record.source, description, record.ref.startsWith('E') ? 'Native event ID ' + (eventID || 'unavailable') : ''].filter(Boolean).join('\n'),
        record.observed_at,
        (cited.has(record.id) ? 'F001\n' : '') + (original?.verified ? 'Stored XML verified' : 'Snapshot only')];
    }), evidence.map((record) => detailedRefs.has(record.ref) ? record.ref : ''));
  if (mode === 'full' || cited.size) {
  startChapter('Evidence appendix');
  write('Snapshot records', true);
  write(mode === 'full' ? 'Detailed entries cover every record in the saved investigation snapshot.' : 'Detailed entries focus on evidence cited in findings. The index lists every record in the saved snapshot.');
  write('Saved text retains capture-time omissions. Preserved native XML is a separate, unchanged custody artifact. See Evidence assurance for receipt status.');
  for (const [title, records] of [
    ['Historical event records', timeline.filter((entry) => detailedRefs.has(entry.ref))],
    ['Listening socket records', inventory.filter((entry) => detailedRefs.has(entry.ref))],
  ] as const) {
    ensureSpace(125);
    write(title + ' (' + records.length + ')', true);
    if (!records.length) write(mode === 'full' ? 'No records in this snapshot.' : 'No cited records in this section.');
    for (const record of records) {
      writeEvidenceRecord(record, cited.has(record.id));
    }
  }
  } else {
    write('Analyst citations have not yet been recorded. Full evidence remains available in the Full Forensic Evidence Report.');
  }
  }
  for (const link of links) {
    const destination = anchors.get(link.destination);
    if (!destination) continue;
    pdf.setPage(link.page);
    pdf.link(link.x, link.y, link.width, 13, { ...destination, magFactor: 'XYZ', zoom: 1 });
  }
  for (const entry of contentsPages) {
    const destination = anchors.get(entry.destination);
    if (!destination) continue;
    pdf.setPage(entry.page).setFont('helvetica', 'normal').setFontSize(9).setTextColor('#526079');
    pdf.text(String(destination.pageNumber), width - margin, entry.y, { align: 'right' });
  }
  const pages = pdf.getNumberOfPages();
  for (let page = 1; page <= pages; page++) {
    pdf.setPage(page).setFontSize(9).setTextColor('#526079');
    pdf.text('Page ' + page + ' of ' + pages, width - margin, height - 25, { align: 'right' });
  }
  return pdf.output('blob');
}
