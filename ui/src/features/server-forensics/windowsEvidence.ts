import type { WindowsEventIdentity } from './types';

export type PreservedWindowsEvent = {
  identity: WindowsEventIdentity;
  groups: Record<string, string[]>;
};

const labels: Record<string, string> = {
  '4798': 'User local group membership enumeration',
  '4799': 'Security-enabled local group membership enumeration',
  '4672': 'Special privileges assigned to new logon',
  '4624': 'Successful logon',
  '4625': 'Failed logon',
  '4688': 'Process creation',
  '4720': 'User account creation',
  '4732': 'Member added to local security group',
  '4733': 'Member removed from local security group',
  '1102': 'Audit log cleared',
};

export function windowsEventLabel(identity?: WindowsEventIdentity) {
  if (identity?.channel?.toLowerCase() !== 'security' || !identity.event_id) return;
  const provider = identity.provider?.toLowerCase();
  const expected = identity.event_id === '1102' ? 'microsoft-windows-eventlog' : 'microsoft-windows-security-auditing';
  return provider === expected ? labels[identity.event_id] : undefined;
}

export function readPreservedWindowsEvent(xml: string): PreservedWindowsEvent | undefined {
  const document = new DOMParser().parseFromString(xml, 'application/xml');
  const event = document.documentElement;
  if (event.localName !== 'Event' || event.namespaceURI !== 'http://schemas.microsoft.com/win/2004/08/events/event') return;
  const system = [...event.children].find((node) => node.localName === 'System');
  if (!system) return;
  function field(name: string, attribute?: string) {
    const node = [...system!.children].find((element) => element.localName === name);
    return (attribute ? node?.getAttribute(attribute) : node?.textContent)?.trim() || undefined;
  }
  const groups: Record<string, string[]> = {};
  const eventData = [...event.children].find((node) => node.localName === 'EventData');
  const userData = [...event.children].find((node) => node.localName === 'UserData');
  const userFields = [...(userData?.querySelectorAll('*') ?? [])].filter((node) => !node.children.length);
  for (const node of [...(eventData?.children ?? []), ...userFields]) {
    const name = node.getAttribute('Name') || node.localName;
    const group = /^subject/i.test(name) ? 'Subject'
      : /^(member|group)/i.test(name) ? 'Group'
      : /(process|parent|commandline)/i.test(name) ? 'Process'
      : /^target/i.test(name) ? 'Target' : 'Event context';
    (groups[group] ??= []).push(name + ' = ' + (node.textContent ?? ''));
  }
  return {
    identity: { event_id: field('EventID'), record_id: field('EventRecordID'), provider: field('Provider', 'Name'),
      channel: field('Channel'), computer: field('Computer'), timestamp: field('TimeCreated', 'SystemTime') },
    groups,
  };
}
