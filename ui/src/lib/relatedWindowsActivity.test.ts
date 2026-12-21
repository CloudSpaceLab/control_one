import { describe, expect, it } from 'vitest';
import type { Alert, TelemetryLog } from './api';
import { isRelevantWindowsActivity, windowsActivityScope } from './relatedWindowsActivity';

describe('related Windows alert activity', () => {
  const alert = {
    tenant_id: 'tenant-1', node_id: 'host-1', context: { contributing_events: [
      { node_id: 'host-1', source_channel: 'Microsoft-Windows-Biometrics/Operational', timestamp: '2026-12-16T12:13:10Z' },
    ] },
  } as unknown as Alert;

  it('restricts both sides of the window to the alert tenant and host', () => {
    expect(windowsActivityScope(alert).query).toEqual({
      tenant_id: 'tenant-1', node_id: 'host-1', since: '2026-12-16T12:08:10.000Z',
      until: '2026-12-16T12:18:10.000Z', limit: 200,
    });
    expect(windowsActivityScope({ ...alert, tenant_id: '' }).query).toBeNull();
    expect(windowsActivityScope({ ...alert, node_id: '', context: { contributing_events: [
      { node_id: 'one', source_channel: 'Biometrics', timestamp: '2026-12-16T12:13:10Z' },
      { node_id: 'two', timestamp: '2026-12-16T12:13:10Z' },
    ] } }).query).toBeNull();
  });

  it('shows biometrics and Windows login outcomes but not unrelated security events', () => {
    const log = (source: string, message: string, labels = {}) =>
      ({ log_source: source, log_message: message, labels } as TelemetryLog);
    expect(isRelevantWindowsActivity(log('Microsoft-Windows-Biometrics/Operational', 'identified'))).toBe(true);
    expect(isRelevantWindowsActivity(log('Security', 'An account was successfully logged on.'))).toBe(true);
    expect(isRelevantWindowsActivity(log('Security', 'other', { 'control_one.windows.event_id': '4625' }))).toBe(true);
    expect(isRelevantWindowsActivity(log('Security', 'A policy was changed.'))).toBe(false);
  });
});
