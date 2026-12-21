import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { Alert } from '@/lib/api';
import { RelatedLinuxActivity } from './RelatedLinuxActivity';

const { client } = vi.hoisted(() => ({ client: { listTelemetryLogs: vi.fn() } }));
vi.mock('@/hooks/useApiClient', () => ({ useApiClient: () => client }));
const alert = { id: 'alert', tenant_id: 'tenant', node_id: 'host', context: { contributing_events: [
  { node_id: 'host', source_os: 'linux', event_type: 'ssh.authentication_failure', timestamp: '2026-12-18T07:49:43Z' },
] } } as unknown as Alert;

describe('related Linux activity panel', () => {
  it('queries only the alert scope and warns when the returned records are limited', async () => {
    client.listTelemetryLogs.mockResolvedValueOnce({ data: [{ id: 'log-1', timestamp: '2026-12-18T07:49:40Z', log_source: '/var/log/auth.log', log_message: 'Failed password for user' }], pagination: { total: 201 } });
    render(<RelatedLinuxActivity alert={alert} />);
    expect(await screen.findByText('Failed password for user')).toBeInTheDocument();
    expect(screen.getByText(/Only the newest 200/)).toBeInTheDocument();
    expect(client.listTelemetryLogs).toHaveBeenCalledWith(expect.objectContaining({ tenant_id: 'tenant', node_id: 'host', limit: 200 }));
  });
  it('reports unavailable data when the request fails', async () => {
    client.listTelemetryLogs.mockRejectedValueOnce(new Error('Forbidden'));
    render(<RelatedLinuxActivity alert={alert} />);
    expect(await screen.findByText(/Data unavailable: related telemetry could not be loaded/)).toBeInTheDocument();
  });
});
