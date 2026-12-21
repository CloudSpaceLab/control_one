import { describe, expect, it } from 'vitest';
import type { Alert, TelemetryLog } from './api';
import { isRelevantLinuxActivity, linuxActivityScope } from './relatedLinuxActivity';

describe('related Linux login activity', () => {
  const alert = { tenant_id: 'tenant', node_id: 'host', context: { contributing_events: [
    { node_id: 'host', source_os: 'linux', event_type: 'ssh.authentication_failure', timestamp: '2026-12-18T07:49:43Z' },
  ] } } as unknown as Alert;
  it('requires a unique tenant and server and uses a bounded five-minute window', () => {
    expect(linuxActivityScope(alert).query).toEqual({ tenant_id: 'tenant', node_id: 'host',
      since: '2026-12-18T07:44:43.000Z', until: '2026-12-18T07:54:43.000Z', limit: 200 });
    expect(linuxActivityScope({ ...alert, tenant_id: '' }).query).toBeNull();
    expect(linuxActivityScope({ ...alert, node_id: 'another' }).query).toBeNull();
    expect(linuxActivityScope({ ...alert, context: { contributing_events: [] } }).linuxAuth).toBe(false);
  });
  it('includes login outcomes and excludes unrelated records', () => {
    const log = (source: string, message: string) => ({ log_source: source, log_message: message } as TelemetryLog);
    expect(isRelevantLinuxActivity(log('/var/log/auth.log', 'Failed password for invalid user'))).toBe(true);
    expect(isRelevantLinuxActivity(log('journald', 'Accepted publickey for user'))).toBe(true);
    expect(isRelevantLinuxActivity(log('/var/log/auth.log', 'package installed'))).toBe(false);
    expect(isRelevantLinuxActivity(log('/var/log/nginx/access.log', 'failed password'))).toBe(false);
  });
});
