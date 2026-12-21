import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ServerForensics } from './ServerForensics';
import type { ServerInvestigation } from './types';

const api = vi.hoisted(() => ({
  listServerInvestigations: vi.fn(),
  getServerInvestigation: vi.fn(),
  updateServerInvestigation: vi.fn(),
}));
vi.mock('@/hooks/useApiClient', () => ({ useApiClient: () => api }));

it('keeps findings and citations while navigating the evidence sections', async () => {
  const observed = '2026-12-16T09:00:00Z';
  const record: ServerInvestigation = {
    revision: 1,
    document: {
      id: 'investigation', title: 'Windows audit review', server: 'Cloudspace', os: 'Windows', node_id: 'node',
      start: observed, end: observed, captured_at: observed, analyst: 'analyst', state: 'Draft',
      coverage: [{ source: 'Telemetry logs / Security', state: 'Observed', note: 'Retained events.', included: 13, retained: 25, earliest: observed, latest: observed }],
      collector_state_available: true,
      collector_gaps: [{ name: 'procmon', state: 'disabled', backoff_reason: 'runtime profile disabled' }],
      timeline: Array.from({ length: 13 }, (_, index) => ({
        id: 'event-' + index, source: 'Telemetry log', observed_at: observed,
        summary: 'Evidence entry ' + index,
        windows: index === 12 ? { event_id: '4634', record_id: '1245', timestamp: '2026-12-16T09:00:00.1234567Z' } : undefined,
      })),
      inventory: [],
    },
  };
  api.listServerInvestigations.mockResolvedValue([record]);
  api.getServerInvestigation.mockResolvedValue(record);
  api.updateServerInvestigation.mockResolvedValue(record);

  const user = userEvent.setup();
  render(<ServerForensics nodeId="node" />);
  await screen.findByRole('button', { name: /^Windows audit review/ });
  await user.click(screen.getByRole('button', { name: 'View all investigations' }));
  await user.type(screen.getByRole('searchbox', { name: 'Search by title' }), 'AUDIT');
  await user.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'Approved');
  expect(screen.getByText('No investigations match these filters.')).toBeVisible();
  await user.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'Draft');
  await user.click(screen.getByRole('button', { name: /^Windows audit review/ }));
  expect(await screen.findByRole('heading', { name: 'Analyst findings' })).toBeVisible();
  expect(screen.getByRole('complementary', { name: 'Evidence coverage' })).toBeVisible();
  expect(screen.getByText('13 of 25')).toBeVisible();
  expect(screen.getByText('Earliest retained')).toBeVisible();
  expect(screen.getByText('Latest retained')).toBeVisible();
  expect(screen.getByRole('heading', { name: 'Known collection gaps' })).toBeVisible();
  expect(screen.getByText('procmon')).toBeVisible();
  expect(screen.queryByText('Evidence entry 0')).not.toBeInTheDocument();

  await user.type(screen.getByRole('textbox', { name: 'Findings' }), 'Root cause undetermined.');
  await user.click(screen.getByRole('button', { name: 'Open timeline' }));
  expect(screen.getByRole('heading', { name: 'Historical event timeline' })).toBeVisible();
  expect(screen.queryByText('Evidence entry 12')).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Show more records' }));
  await user.click(screen.getByText('Evidence entry 12', { selector: 'strong', exact: true }));
  expect(screen.getByText('4634', { exact: true })).toBeVisible();
  expect(screen.getByText('1245', { exact: true })).toBeVisible();
  expect(screen.getByText('2026-12-16T09:00:00.1234567Z', { exact: true })).toBeVisible();
  await user.click(screen.getByRole('checkbox', { name: 'Cite record event-12' }));
  await user.click(screen.getByRole('tab', { name: /^inventory$/i }));
  expect(screen.getByText('Freshness is undetermined for this snapshot.')).toBeVisible();
  expect(screen.getByRole('combobox', { name: 'Freshness threshold' })).toHaveValue('168');
  await user.selectOptions(screen.getByRole('combobox', { name: 'Freshness threshold' }), '720');
  expect(screen.getByRole('heading', { name: 'Latest service inventory' })).toBeVisible();

  await user.click(screen.getByRole('tab', { name: /^review$/i }));
  expect(screen.getByRole('textbox', { name: 'Findings' })).toHaveValue('Root cause undetermined.');
  expect(screen.getByText('1 cited record')).toBeVisible();
  await user.click(screen.getByText('Risk assessment', { exact: true }));
  await user.selectOptions(screen.getByRole('combobox', { name: 'Severity' }), 'low');
  await user.type(screen.getByRole('textbox', { name: 'Next action' }), 'Review source evidence.');
  await user.click(screen.getByRole('button', { name: 'Save findings' }));
  expect(api.updateServerInvestigation).toHaveBeenCalledWith('node', 'investigation', expect.objectContaining({
    action: 'save', revision: 1, findings: 'Root cause undetermined.', evidence_ids: ['event-12'],
    assessment: expect.objectContaining({ severity: 'low', next_action: 'Review source evidence.' }),
  }));
});
