import { describe, expect, it } from 'vitest';
import { serverReportSummary } from './reportSummary';
import type { ServerInvestigation } from './types';

describe('server forensic report summary', () => {
  it('summarizes the selected period and retained observations without inferring continuity or geography', () => {
    const report = { start: '2026-12-18T08:00:00Z', end: '2026-12-18T10:30:00Z', timeline: [
      { source: 'Security', observed_at: '2026-12-18T09:00:00Z' },
      { source: 'Security', observed_at: '2026-12-18T08:15:00Z' },
      { source: 'System', observed_at: 'invalid' },
    ] } as unknown as ServerInvestigation['document'];
    const summary = serverReportSummary(report);
    expect(summary.duration).toBe('2h 30m');
    expect(summary.span).toContain('18 Dec 2026, 08:15:00 UTC to 18 Dec 2026, 09:00:00 UTC');
    expect(summary.sources).toEqual([['Security', 2], ['System', 1]]);
    expect(summary.geography).toContain('unavailable');
    expect(summary.continuity).toContain('does not establish continuous activity');
  });
  it('handles missing evidence and an invalid period', () => {
    const report = { start: 'invalid', end: '', timeline: [] } as unknown as ServerInvestigation['document'];
    expect(serverReportSummary(report).duration).toBe('Unavailable');
    expect(serverReportSummary(report).span).toContain('No retained');
  });
  it('reports sourced country estimates with their evidence reference and uncertainty', () => {
    const report = { start: '2026-12-18T08:00:00Z', end: '2026-12-18T09:00:00Z', timeline: [
      { source: 'Security', observed_at: '2026-12-18T08:10:00Z', origin: { ip: '8.8.8.8', country: 'United States', country_code: 'US', source: 'dbip-lite', dataset_version: '2026-10' } },
    ] } as unknown as ServerInvestigation['document'];
    const summary = serverReportSummary(report);
    expect(summary.geography).toContain('E1: 8.8.8.8, United States (US), dbip-lite dataset 2026-10');
    expect(summary.geography).toContain('does not establish');
  });
});
