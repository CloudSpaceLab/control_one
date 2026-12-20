import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ServerPackages } from './ServerPackages';
import { ServerRecommendations } from './ServerRecommendations';

const api = vi.hoisted(() => ({ listNodePackages: vi.fn(), listRecommendations: vi.fn() }));
vi.mock('@/hooks/useApiClient', () => ({ useApiClient: () => api }));

it('shows a short installed list, keeps system filtering, and exposes patch evidence on demand', async () => {
  api.listNodePackages.mockResolvedValue({
    data: [
      ...Array.from({ length: 21 }, (_, index) => ({ name: 'App ' + index, version: '1.0', source: 'native' })),
      { name: 'System driver', version: '2.0', source: 'native', is_system: true },
    ],
  });
  const user = userEvent.setup();
  render(<ServerPackages nodeId="node" />);
  expect(await screen.findByRole('rowheader', { name: 'App 0' })).toBeVisible();
  expect(screen.queryByRole('rowheader', { name: 'App 20' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Show more packages' }));
  expect(screen.getByRole('rowheader', { name: 'App 20' })).toBeVisible();
  expect(screen.queryByRole('rowheader', { name: 'System driver' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('checkbox', { name: 'Hide system packages' }));
  await user.type(screen.getByRole('searchbox', { name: 'Filter packages' }), 'driver');
  expect(screen.getByRole('rowheader', { name: 'System driver' })).toBeVisible();
  expect(screen.queryByRole('rowheader', { name: 'App 0' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('tab', { name: 'Assessment' }));
  expect(screen.getByText('Assessment evidence unavailable')).toBeVisible();
  await user.click(screen.getByRole('tab', { name: 'Verification' }));
  expect(screen.getByText('Execution and verified outcome')).toBeVisible();
});

it('retains server and tenant-wide recommendations and opens patch evidence separately', async () => {
  api.listNodePackages.mockResolvedValue({ data: [] });
  api.listRecommendations.mockResolvedValue({
    data: [
      { title: 'Cloudspace recommendation', rationale: 'Check the server', evidence: { node_id: 'node' } },
      { title: 'Tenant recommendation', rationale: 'Check the fleet', evidence: {} },
      { title: 'Other server recommendation', rationale: 'Different server', evidence: { node_id: 'other' } },
    ],
  });
  const user = userEvent.setup();
  render(<ServerRecommendations nodeId="node" tenantId="tenant" health={null} />);
  expect(await screen.findByRole('heading', { name: 'Cloudspace recommendation' })).toBeVisible();
  expect(screen.getByRole('heading', { name: 'Tenant recommendation' })).toBeVisible();
  expect(screen.queryByRole('heading', { name: 'Other server recommendation' })).not.toBeInTheDocument();
  await user.click(screen.getByRole('tab', { name: 'Patch evidence' }));
  expect(await screen.findByRole('link', { name: 'Open tenant patch review policy and ownership' })).toBeVisible();
});
