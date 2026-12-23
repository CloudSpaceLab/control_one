// @vitest-environment node
import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { buildServerForensicsPDF } from './report';
import type { ServerInvestigation } from './types';

describe('server forensic PDF', () => {
  it('generates a readable PDF container with enough pages for a long timeline', async () => {
    const observed = '2026-12-16T09:00:00Z';
    const record: ServerInvestigation = { revision: 3, document: {
      id: 'investigation', server: 'lab-server', os: 'Windows', node_id: 'node',
      start: observed, end: observed, captured_at: observed, analyst: 'analyst', state: 'Approved',
      findings: 'Root cause undetermined.', evidence_ids: ['event-0'],
      assessment: { disposition: 'suspicious', severity: 'low', confidence: 'medium', impact: 'Undetermined', next_action: 'Check the source evidence' },
      coverage: [{ source: 'Telemetry logs', state: 'Observed', note: 'Retained events.' }, { source: 'Agent log delivery queue', state: 'Observed', note: '3 durable log batches queued for delivery; Windows log backlog is not measured.' }],
      timeline: Array.from({ length: 40 }, (_, index) => ({
        id: 'event-' + index, source: 'Telemetry log', observed_at: observed,
        windows: index === 0 ? { event_id: '4634', record_id: '1245', timestamp: '2026-12-16T09:00:00.1234567Z' } : undefined,
        summary: index === 0
          ? Array.from({ length: 100 }, (_, line) => 'Cited log line ' + line).join('\n') + '\nEnd of cited excerpt'
          : ('Retained record ' + index + '. ').repeat(12),
      })),
      inventory: [{ id: 'service-one', source: 'Service inventory', observed_at: observed, summary: 'sample.exe (unknown), port 8443' }],
      reviews: [{ reviewer: 'supervisor', action: 'approve', at: observed, reviewed_revision: 2 }],
    } };
    const result = buildServerForensicsPDF(record, new Date(observed), { mode: 'full' });
    const bytes = Buffer.from(await result.arrayBuffer()).toString('latin1');
    expect(result.type).toBe('application/pdf');
    expect(bytes.startsWith('%PDF-')).toBe(true);
    expect(bytes.match(/\/Type \/Page\b/g)?.length).toBeGreaterThan(1);
    const pages = [...bytes.matchAll(/\/Length (\d+)\s*\/Filter \/FlateDecode\s*>>\r?\nstream\r?\n/g)].map((match) => {
      const start = match.index + match[0].length;
      return inflateSync(Buffer.from(bytes.slice(start, start + Number(match[1])), 'latin1')).toString('latin1');
    });
    expect(pages[0]).toContain('Forensic evidence');
    expect(pages[0]).toContain('Root cause undetermined.');
    expect(pages[0]).toContain('Disposition Suspicious / Severity Low / Confidence Medium');
    expect(pages.join('\n')).toContain('Next action Check the source evidence');
    expect(pages[0]).not.toContain('Retained record 0');
    const overview = pages.find((page) => page.includes('Network Socket and Process Inventory'));
    expect(overview).toContain('sample.exe');
    expect(overview).toContain('8443');
    const appendix = pages.slice(pages.findIndex((page) => page.includes('Evidence appendix') && page.includes('Snapshot records'))).join('\n');
    expect(appendix).toContain('Record service-one');
    expect(appendix).toContain('Record event-39');
    expect(appendix).toContain('Retained record 39.');
    expect(appendix).toContain('E1 - continued');
    expect(appendix).toContain('Related finding F001');
    expect(appendix).toContain('End of cited excerpt');
    expect(appendix).toContain('Native event ID: 4634');
    expect(appendix).toContain('Native record ID: 1245');
    expect(appendix).toContain('Source timestamp: 2026-12-16T09:00:00.1234567Z');
    const soc = Buffer.from(await buildServerForensicsPDF(record, new Date(observed)).arrayBuffer()).toString('latin1');
    const executive = Buffer.from(await buildServerForensicsPDF(record, new Date(observed), { mode: 'executive' }).arrayBuffer()).toString('latin1');
    const count = (content: string) => content.match(/\/Type \/Page\b/g)?.length ?? 0;
    expect(count(soc)).toBeLessThan(count(bytes));
    expect(count(executive)).toBeLessThan(count(soc));
    expect(soc).toContain('/Subtype /Link');
    const decoded = (content: string) => [...content.matchAll(/\/Length (\d+)\s*\/Filter \/FlateDecode\s*>>\r?\nstream\r?\n/g)].map((match) => {
      const start = match.index + match[0].length;
      return inflateSync(Buffer.from(content.slice(start, start + Number(match[1])), 'latin1')).toString('latin1');
    }).join('\n');
    expect(decoded(soc)).toContain('3 durable log batches');
    expect(decoded(executive)).toContain('3 durable log batches');
  });
});
