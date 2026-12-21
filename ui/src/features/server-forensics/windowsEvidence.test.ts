// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';
import { readPreservedWindowsEvent, windowsEventLabel } from './windowsEvidence';

describe('preserved Windows evidence', () => {
  it('reads native source fields and audit-clear subject data', () => {
    const event = readPreservedWindowsEvent(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Eventlog"/><EventID>1102</EventID><EventRecordID>42</EventRecordID>
        <TimeCreated SystemTime="2026-12-17T00:00:00Z"/><Channel>Security</Channel><Computer>lab</Computer></System>
      <UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
        <SubjectUserName>operator</SubjectUserName></LogFileCleared></UserData>
    </Event>`);
    expect(event?.identity).toEqual({
      provider: 'Microsoft-Windows-Eventlog', event_id: '1102', record_id: '42',
      timestamp: '2026-12-17T00:00:00Z', channel: 'Security', computer: 'lab',
    });
    expect(event?.groups.Subject).toEqual(['SubjectUserName = operator']);
    expect(windowsEventLabel(event?.identity)).toBe('Audit log cleared');
  });

  it('uses the Windows security provider before interpreting an event number', () => {
    const identity = { channel: 'Security', provider: 'Microsoft-Windows-Security-Auditing' };
    expect(windowsEventLabel({ ...identity, event_id: '4799' })).toContain('enumeration');
    expect(windowsEventLabel({ ...identity, event_id: '4732' })).toContain('Member added');
    expect(windowsEventLabel({ ...identity, event_id: '4672' })).toBe('Special privileges assigned to new logon');
    expect(windowsEventLabel({ ...identity, event_id: '4799', provider: 'Other' })).toBeUndefined();
    expect(windowsEventLabel({ ...identity, event_id: '4799', channel: 'Application' })).toBeUndefined();
  });
});
