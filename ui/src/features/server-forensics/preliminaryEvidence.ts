import type { ServerEvidence } from './types';

const descriptions: [RegExp, string][] = [
  [/local group membership was enumerated|local group membership enumeration/i, 'Local group membership enumeration'],
  [/could not determine the identity|failed to identify|biometric sample identification failed/i, 'Unsuccessful biometric identification'],
  [/successfully identified|successfully determined the identity/i, 'Successful biometric identification'],
  [/successfully authorized|biometric authorization succeeded/i, 'Successful biometric authorization'],
  [/account was successfully logged on/i, 'Successful account logon'],
  [/account failed to log on/i, 'Failed account logon'],
  [/account was logged off/i, 'Account logoff'],
  [/special privileges assigned to new logon/i, 'Special privileges assigned'],
  [/using explicit credentials/i, 'Explicit credential logon attempt'],
  [/user account was changed/i, 'Account changed'],
  [/vault credential/i, 'Vault credential activity'],
  [/protector.*(?:updated|changed)|(?:updated|changed).*protector/i, 'Windows Hello protector activity'],
];

type ActivityGroup = { source: string; category: string; records: (ServerEvidence & { ref: string })[] };

export function preliminaryActivity(records: (ServerEvidence & { ref: string })[]) {
  const grouped = new Map<string, ActivityGroup>();
  for (const record of records) {
    const firstLine = record.summary.trim().split(/\r?\n/, 1)[0];
    const category = descriptions.find(([pattern]) => pattern.test(firstLine))?.[1] ?? 'Other retained activity';
    const key = record.source + '\n' + category;
    const group = grouped.get(key) ?? { source: record.source, category, records: [] };
    group.records.push(record);
    grouped.set(key, group);
  }
  return [...grouped.values()].map((group) => ({
    ...group, records: [...group.records].sort((a, b) => a.observed_at.localeCompare(b.observed_at)),
  })).sort((a, b) => a.records[0].observed_at.localeCompare(b.records[0].observed_at));
}

export function reportSourceLabel(source: string) {
  if (source === 'Security events') return 'SIEM detection events';
  if (source === 'Current service inventory') return 'Latest retained socket inventory';
  return source;
}
