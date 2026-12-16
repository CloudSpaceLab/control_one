import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Alert, CorrelationRule } from '../lib/api';
import { saveBlob } from '../lib/download';
import { Alerts, alertAccessReviewRoute, alertCategory, alertContextPills, alertDispositionPill, alertInvestigationRoute, alertResolutionFacts, alertScope, eventEvidenceFacts, sortContributingEvents, withAlertReturnContext } from './Alerts';

vi.mock('../lib/download', () => ({ saveBlob: vi.fn() }));

it('sorts contributing evidence newest first and keeps undated events last', () => {
  const events = sortContributingEvents([
    { timestamp: '2026-09-25T09:34:21Z', event_id: 'old' },
    { timestamp: '2026-09-25T09:34:26Z', event_id: 'new' },
    { event_id: 'undated' },
  ]);
  expect(events.map((event) => event.event_id)).toEqual(['new', 'old', 'undated']);
});

it('describes recorded event resources and marks missing evidence unavailable', () => {
  const facts = Object.fromEntries(eventEvidenceFacts({ tenant_id: 'tenant-1', node_id: 'node-1', dst_ip: '192.0.2.1', dst_port: 443, protocol: 'tcp', path: '/etc/example', severity: 'warning', source_os: 'windows', source_channel: 'Microsoft-Windows-Biometrics/Operational', source_event_id: '1005', event_id: 'evt-1', sensor_name: 'ELAN WBF Fingerprint Sensor' }));
  expect(facts.Tenant).toBe('tenant-1');
  expect(facts.Host).toBe('node-1');
  expect(facts['Observed resource']).toContain('Destination: 192.0.2.1 port 443 (tcp)');
  expect(facts['Observed resource']).toContain('Path: /etc/example');
  expect(facts['Observed resource']).toContain('Sensor: ELAN WBF Fingerprint Sensor');
  expect(facts['Source OS']).toBe('windows');
  expect(facts['Source channel']).toContain('Biometrics');
  expect(facts['Source event ID']).toBe('1005');
  expect(facts['Event reference']).toBe('evt-1');
  expect(Object.fromEntries(eventEvidenceFacts({}))['Observed resource']).toContain('not recorded');
});

it('classifies Windows authentication failures as credential alerts', () => {
  const alert = {
    ...({} as Alert),
    source: 'correlation',
    title: 'Phase 3 demo - Windows repeated login failures',
    summary: 'correlation rule fired',
    context: {
      event_type: 'security.event',
      contributing_events: [{
        event_type: 'windows.authentication_failure',
        message: 'The Windows Biometric Service could not determine the identity of the sample',
      }],
    },
  } as Alert;

  expect(alertCategory(alert)).toBe('credential');
});

it('shows the affected node name and id when only event evidence identifies it', () => {
  const alert = {
    ...({} as Alert),
    context: {
      contributing_events: [{ hostname: 'Cloudspace', node_id: 'node-1' }],
    },
  } as Alert;

  expect(alertScope(alert)).toBe('node Cloudspace (node-1)');
});

const mocks = vi.hoisted(() => {
  const listAlerts = vi.fn();
  const getAlert = vi.fn();
  const ackAlert = vi.fn();
  const updateAlertDisposition = vi.fn();
  const reviewAlert = vi.fn();
  const listCorrelationRules = vi.fn();
  const createCorrelationRule = vi.fn();
  const deleteCorrelationRule = vi.fn();
  const createAlertSOCCase = vi.fn();
	const attachAlertSOCCase = vi.fn();
	const listSOCCases = vi.fn();
  const updateAlertWorkflow = vi.fn();
  return {
    apiClient: {
      getNode: vi.fn().mockResolvedValue({ id: 'node-1', tenant_id: 'tenant-1', hostname: 'demo-system.local' }),
      listAlerts,
      getAlert,
      generateAlertAIReview: vi.fn(),
      ackAlert,
      updateAlertDisposition,
      reviewAlert,
      listCorrelationRules,
      createCorrelationRule,
      deleteCorrelationRule,
      createAlertSOCCase,
		attachAlertSOCCase,
		listSOCCases,
      updateAlertWorkflow,
    },
    listAlerts,
    getAlert,
    ackAlert,
    updateAlertDisposition,
    reviewAlert,
    listCorrelationRules,
    createCorrelationRule,
    deleteCorrelationRule,
    createAlertSOCCase,
	attachAlertSOCCase,
	listSOCCases,
    updateAlertWorkflow,
    currentTenantId: 'tenant-1' as string | null,
    tenantList: [{ id: 'tenant-1', name: 'Bank Tenant', created_at: '2026-01-01T00:00:00Z' }],
    currentRoles: ['operator'] as string[],
    setCurrentTenantId: vi.fn(),
  };
});

vi.mock('../components/kit', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../components/kit')>();
  return {
    ...actual,
    Chart: ({ ariaLabel }: { ariaLabel?: string }) => (
      <div role="img" aria-label={ariaLabel ?? 'chart'} />
    ),
  };
});

vi.mock('../hooks/useApiClient', () => ({
  useApiClient: () => mocks.apiClient,
}));

vi.mock('../hooks/useEventStream', () => ({
  useEventStream: vi.fn(),
}));

vi.mock('../providers/TenantProvider', () => ({
  useTenant: () => ({
    tenants: mocks.tenantList,
    currentTenantId: mocks.currentTenantId,
    setCurrentTenantId: mocks.setCurrentTenantId,
  }),
}));

vi.mock('../providers/AuthProvider', () => ({
  useAuth: () => ({
    profile: { roles: mocks.currentRoles },
  }),
}));

const alertRow: Alert = {
  id: 'alert-1',
  tenant_id: 'tenant-1',
  source: 'correlation',
  severity: 'critical',
  title: 'Critical SSH burst',
  summary: 'Multiple failed SSH attempts from 203.0.113.9',
  state: 'open',
  opened_at: '2026-06-08T00:00:00Z',
  context: {
    source_ip: '203.0.113.9',
    event_type: 'auth failure',
    matched_event_count: 4,
    window_s: 20,
    notification_state: 'suppressed',
    contributing_events: [{ timestamp: '2026-06-08T00:00:00Z', event_type: 'ssh.authentication_failure', src_ip: '203.0.113.9', user_name: 'root' }],
  },
};

const ruleRow = {
  id: 'rule-1',
  tenant_id: 'tenant-1',
  name: 'SSH brute force',
  severity: 'critical',
  enabled: true,
  conditions: {},
  created_at: '2026-06-08T00:00:00Z',
  updated_at: '2026-06-08T00:00:00Z',
} as unknown as CorrelationRule;

function renderAlerts(initialEntry = '/alerts') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <Alerts />
    </MemoryRouter>,
  );
}

function paginated<T>(data: T[]) {
  return {
    data,
    pagination: { total: data.length, count: data.length, limit: 100, offset: 0, nextOffset: null, prevOffset: null },
  };
}

describe('Alerts page failure states', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.apiClient.getNode.mockReset().mockResolvedValue({ id: 'node-1', tenant_id: 'tenant-1', hostname: 'demo-system.local' });
    mocks.currentTenantId = 'tenant-1';
    mocks.tenantList = [{ id: 'tenant-1', name: 'Bank Tenant', created_at: '2026-01-01T00:00:00Z' }];
    mocks.currentRoles = ['operator'];
    mocks.listAlerts.mockResolvedValue(paginated([alertRow]));
    mocks.getAlert.mockResolvedValue(alertRow);
    mocks.ackAlert.mockResolvedValue(undefined);
    mocks.updateAlertDisposition.mockResolvedValue({ ...alertRow, state: 'resolved' });
    mocks.reviewAlert.mockResolvedValue({ ...alertRow, state: 'resolved' });
    mocks.listCorrelationRules.mockResolvedValue(paginated([ruleRow]));
    mocks.createCorrelationRule.mockResolvedValue(ruleRow);
    mocks.deleteCorrelationRule.mockResolvedValue(undefined);
    mocks.createAlertSOCCase.mockResolvedValue({ case_id: 'case-1' });
	mocks.attachAlertSOCCase.mockResolvedValue({ case_id: 'case-existing' });
	mocks.listSOCCases.mockResolvedValue({ data: [], pagination: { total: 0, limit: 50, offset: 0 } });
    mocks.updateAlertWorkflow.mockResolvedValue(alertRow);
  });

  it.each([
    ['exfiltration', ['/security/network?tab=ip-behavior', '/control-room/exposure']],
    ['credential', ['/access']],
    ['exploit', ['/security/webservers']],
    ['scanner', ['/security/webservers']],
    ['malware', ['/nodes', '/audit']],
    ['exposure', ['/control-room/exposure', '/security/network?tab=firewall']],
    ['secret', ['/data-security', '/secrets']],
    ['privilege', ['/access', '/sessions']],
    ['patch', ['/infrastructure/patch']],
    ['compliance', ['/compliance']],
    ['generic', ['/control-room', '/audit']],
  ])('preserves return context on every %s modal destination', async (category, destinations) => {
    const id = 'alert /?&=+#é';
    const row = { ...alertRow, id, title: category, summary: '', context: { src_ip: '203.0.113.9' } };
    mocks.getAlert.mockResolvedValue(row);
    mocks.listSOCCases.mockResolvedValue({ data: [{ case_id: 'case /&1', status: 'open', evidence: { alert_id: id } }] });
    renderAlerts(`/alerts?alert_id=${encodeURIComponent(id)}`);
    const dialog = await screen.findByRole('dialog', { name: /resolve alert with evidence/i });
    await within(dialog).findByRole('link', { name: 'Open SOC case' });
    const urls = within(dialog).getAllByRole('link').map((link) => new URL(link.getAttribute('href')!, 'http://local'));
    for (const url of urls) {
      expect(url.searchParams.getAll('fromAlert')).toEqual([id]);
      expect(url.search).toContain(`fromAlert=${encodeURIComponent(id)}`);
    }
    for (const destination of [...destinations, '/security/network?tab=blocks', '/investigate/ip/203.0.113.9?audit=1', '/cases?case_id=case%20%2F%261']) {
      const expected = new URL(destination, 'http://local');
      expect(urls.some((url) => url.pathname === expected.pathname && [...expected.searchParams].every(([key, value]) => url.searchParams.get(key) === value))).toBe(true);
    }
    expect(urls.some((url) => url.pathname === '/audit' && url.searchParams.get('q') === id)).toBe(true);
    if (category === 'credential' || category === 'privilege') {
      const access = urls.find((url) => url.pathname === '/access')!;
      expect(access.searchParams.get('alert_id')).toBe(id);
      expect(access.searchParams.get('from')).toBe(row.opened_at);
      expect(access.searchParams.get('to')).toBe(row.opened_at);
    }
  });

  it('loads exact All tenants alert totals and keeps tenant identity visible', async () => {
    mocks.currentTenantId = null;
    mocks.tenantList = [
      { id: 'tenant-1', name: 'Bank A', created_at: '2026-01-01T00:00:00Z' },
      { id: 'tenant-2', name: 'Bank B', created_at: '2026-01-02T00:00:00Z' },
    ];
    const second = {
      ...alertRow,
      id: 'alert-2',
      tenant_id: 'tenant-2',
      severity: 'high',
      title: 'Suspicious outbound transfer',
    };
    mocks.listAlerts.mockImplementation(async (params: { severity?: string; tenantId?: string }) => {
      expect(params.tenantId).toBeUndefined();
      if (params.severity === 'critical') {
        return {
          data: [alertRow],
          pagination: { total: 3, count: 1, limit: 1, offset: 0, nextOffset: null, prevOffset: null },
        };
      }
      if (params.severity === 'high') {
        return {
          data: [second],
          pagination: { total: 5, count: 1, limit: 1, offset: 0, nextOffset: null, prevOffset: null },
        };
      }
      return {
        data: [alertRow, second],
        pagination: { total: 18, count: 2, limit: 25, offset: 0, nextOffset: 25, prevOffset: null },
      };
    });

    renderAlerts();

    expect((await screen.findAllByText('Bank A')).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Bank B').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('Suspicious outbound transfer')).toBeInTheDocument();
    expect(screen.getAllByText('18').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('3').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('5').length).toBeGreaterThanOrEqual(1);
    expect(mocks.listAlerts).toHaveBeenCalledWith(expect.objectContaining({ tenantId: undefined, limit: 25, offset: 0 }));
  });

  it('does not show all-clear or empty inbox copy when alerts fail to load', async () => {
    mocks.listAlerts.mockRejectedValueOnce(new Error('alerts store unavailable'));

    renderAlerts();

    expect(await screen.findByRole('alert')).toHaveTextContent('alerts store unavailable');
    expect(screen.getByText('Alerts could not be loaded')).toBeInTheDocument();
    expect(screen.queryByText('All clear')).not.toBeInTheDocument();
    expect(screen.queryByText('No alerts')).not.toBeInTheDocument();
  });

  it('keeps failed acknowledgements visible and names the row action', async () => {
    const user = userEvent.setup();
    mocks.ackAlert.mockRejectedValueOnce(new Error('ack denied'));

    renderAlerts();

    await user.click(await screen.findByRole('button', { name: /acknowledge alert critical ssh burst/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Ack failed for Critical SSH burst: ack denied',
    );
    expect(screen.getByText('Critical SSH burst')).toBeInTheDocument();
  });

  it('keeps failed alert dispositions visible in the resolution modal', async () => {
    const user = userEvent.setup();
    mocks.updateAlertDisposition.mockRejectedValueOnce(new Error('evidence gate denied'));

    renderAlerts();

    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    const dialog = screen.getByRole('dialog', { name: /resolve alert with evidence/i });
    await user.selectOptions(within(dialog).getByLabelText(/disposition/i), 'false_positive');
    await user.type(within(dialog).getByLabelText(/evidence reason/i), 'Confirmed scanner noise, no blast radius.');
    await user.click(within(dialog).getByRole('button', { name: /record disposition/i }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'Alert disposition failed: evidence gate denied',
    );
    expect(screen.getByRole('dialog', { name: /resolve alert with evidence/i })).toBeInTheDocument();
  });

  it('requires reason and evidence before recording a true_positive or resolved disposition', async () => {
    const user = userEvent.setup();

    renderAlerts();

    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    const dialog = screen.getByRole('dialog', { name: /resolve alert with evidence/i });
    const confirm = within(dialog).getByRole('button', { name: /record disposition/i });

    expect(within(dialog).getByLabelText(/disposition/i)).toHaveValue('true_positive');
    expect(confirm).toBeDisabled();

    await user.selectOptions(within(dialog).getByLabelText(/disposition/i), 'resolved');
    await user.type(within(dialog).getByLabelText(/evidence reason/i), 'Would that the evidence gate were satisfied.');
    expect(confirm).toBeDisabled();

    await user.selectOptions(within(dialog).getByLabelText(/disposition/i), 'benign_positive');
    expect(confirm).toBeDisabled();

    await user.selectOptions(within(dialog).getByLabelText(/disposition/i), 'accepted_risk');
    expect(confirm).toBeDisabled();

    await user.selectOptions(within(dialog).getByLabelText(/disposition/i), 'false_positive');
    expect(confirm).toBeEnabled();
  });

  it('defaults admins to compact supervisor review and approves a recorded disposition', async () => {
    const user = userEvent.setup();
    mocks.currentRoles = ['admin'];
    const reviewed = {
      ...alertRow,
      state: 'acked' as const,
      acked_at: '2026-06-08T00:05:00Z',
      acked_by: 'analyst-1',
      disposition: {
        value: 'true_positive' as const,
        reason: 'Contained source and linked evidence.',
        updated_at: '2026-06-08T00:06:00Z',
      },
    };
    mocks.listAlerts.mockResolvedValue(paginated([reviewed]));
    mocks.getAlert.mockResolvedValue(reviewed);

    renderAlerts();

    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    const dialog = await screen.findByRole('dialog', { name: /review alert disposition/i });
    expect(within(dialog).getByText(/contained source and linked evidence/i)).toBeInTheDocument();
    expect(within(dialog).queryByText(/recommended resolution actions/i)).not.toBeInTheDocument();

    await user.click(within(dialog).getByRole('button', { name: /approve & close/i }));
    expect(mocks.reviewAlert).toHaveBeenCalledWith('alert-1', 'approve_close', '2026-06-08T00:06:00Z');
  });

  it('lets an admin reopen a resolved alert for more investigation', async () => {
    const user = userEvent.setup();
    mocks.currentRoles = ['admin'];
    const reviewed = {
      ...alertRow,
      state: 'resolved' as const,
      disposition: {
        value: 'false_positive' as const,
        reason: 'Initial review marked it false positive.',
      },
    };
    mocks.listAlerts.mockResolvedValue(paginated([reviewed]));
    mocks.getAlert.mockResolvedValue(reviewed);

    renderAlerts();

    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    const dialog = await screen.findByRole('dialog', { name: /review alert disposition/i });
    await user.click(within(dialog).getByRole('button', { name: /^reopen$/i }));
    expect(mocks.reviewAlert).toHaveBeenCalledWith('alert-1', 'reopen');
  });

  it('lets an existing SOC case provide evidence for a real alert after reopening', async () => {
    const user = userEvent.setup();
    mocks.listSOCCases.mockResolvedValue({
      data: [{ case_id: 'case-1', status: 'open', evidence: { alert_id: 'alert-1' } }],
      pagination: { total: 1, limit: 50, offset: 0 },
    });

    renderAlerts('/alerts?alert_id=alert-1');
    const dialog = await screen.findByRole('dialog', { name: /resolve alert with evidence/i });
    expect(mocks.getAlert).toHaveBeenCalledWith('alert-1');
    expect(await within(dialog).findByText(/soc case attached as resolution evidence/i)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/evidence reason/i), 'Investigation continues in the linked SOC case.');
    expect(within(dialog).getByRole('button', { name: /record disposition/i })).toBeEnabled();
  });

  it('shows the correlation activity summary and contributing events', async () => {
    const user = userEvent.setup();
    renderAlerts();
    expect(await screen.findByText('Activity: 4 in 20s')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /review alert critical ssh burst/i }));
    expect(screen.getByText('Contributing events (1)')).toBeInTheDocument();
    expect(screen.getByText(/ssh\.authentication_failure/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /create soc case with evidence/i })).toBeInTheDocument();
  });

	it('requires confirmation before creating a SOC case', async () => {
		const user = userEvent.setup();
		renderAlerts();
		await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
		await user.click(screen.getByRole('button', { name: /create soc case with evidence/i }));
		expect(mocks.createAlertSOCCase).not.toHaveBeenCalled();
		expect(screen.getByText(/create a new soc case/i)).toBeInTheDocument();
		await user.click(screen.getByRole('button', { name: /confirm creation/i }));
		expect(mocks.createAlertSOCCase).toHaveBeenCalledWith('alert-1');
	});

  it('saves analyst assignment and notes from alert review', async () => {
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    await user.type(screen.getByLabelText(/assigned analyst/i), 'analyst@example.com');
    await user.type(screen.getByLabelText(/analyst note/i), 'Validated the four failed SSH events.');
    await user.click(screen.getByRole('button', { name: /save assignment and note/i }));
    expect(mocks.updateAlertWorkflow).toHaveBeenCalledWith('alert-1', {
      assigned_to: 'analyst@example.com',
      note: 'Validated the four failed SSH events.',
    });
  });

  it('does not show a false empty state when correlation rules fail to load', async () => {
    const user = userEvent.setup();
    mocks.listCorrelationRules.mockRejectedValueOnce(new Error('rules unavailable'));

    renderAlerts();

    await user.click(screen.getByRole('button', { name: /correlation rules/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent('rules unavailable');
    expect(screen.getByText('Correlation rules could not be loaded')).toBeInTheDocument();
    expect(screen.queryByText('No correlation rules')).not.toBeInTheDocument();
  });

  it('keeps failed correlation rule creates visible in the create form', async () => {
    const user = userEvent.setup();
    mocks.listCorrelationRules.mockResolvedValueOnce(paginated([]));
    mocks.createCorrelationRule.mockRejectedValueOnce(new Error('duplicate rule'));

    renderAlerts();

    await user.click(screen.getByRole('button', { name: /correlation rules/i }));
    await user.click(await screen.findByRole('button', { name: /new rule/i }));
    await user.type(screen.getByLabelText(/name/i), 'SSH brute force');
    await user.click(screen.getByRole('button', { name: /^create$/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Correlation rule create failed: duplicate rule',
    );
    expect(screen.getByLabelText(/name/i)).toHaveValue('SSH brute force');
  });

  it('offers process name when authoring a correlation condition', async () => {
    const user = userEvent.setup();

    renderAlerts();

    await user.click(screen.getByRole('button', { name: /correlation rules/i }));
    await user.click(await screen.findByRole('button', { name: /new rule/i }));
    await user.click(screen.getByRole('button', { name: /add condition/i }));

    expect(screen.getAllByRole('option', { name: 'Process name' }).length).toBeGreaterThanOrEqual(2);
    expect(
      within(screen.getByRole('listbox', { name: 'Group events by' })).getByRole('option', { name: 'Process name' }),
    ).toBeInTheDocument();
  });

  it('saves rule-specific email delivery settings', async () => {
    const user = userEvent.setup();
    mocks.listCorrelationRules.mockResolvedValueOnce(paginated([]));

    renderAlerts();

    await user.click(screen.getByRole('button', { name: /correlation rules/i }));
    await user.click(await screen.findByRole('button', { name: /new rule/i }));
    await user.type(screen.getByLabelText(/name/i), 'AnyDesk connection');
    await user.type(screen.getByLabelText(/alert delivery/i), 'soc@example.test');
    await user.selectOptions(screen.getByLabelText(/minimum severity/i), 'critical');
    await user.click(screen.getByRole('button', { name: /^create$/i }));

    expect(mocks.createCorrelationRule).toHaveBeenCalledWith(expect.objectContaining({
      notification_policy: {
        email_recipients: ['soc@example.test'],
        webhook_ids: [],
        minimum_severity: 'critical',
      },
    }));
  });

  it('keeps failed correlation rule deletes visible in the confirmation modal', async () => {
    const user = userEvent.setup();
    mocks.deleteCorrelationRule.mockRejectedValueOnce(new Error('rule still in use'));

    renderAlerts();

    await user.click(screen.getByRole('button', { name: /correlation rules/i }));
    await user.click(await screen.findByRole('button', { name: /delete correlation rule ssh brute force/i }));
    const dialog = screen.getByRole('dialog', { name: /delete correlation rule/i });
    expect(dialog).toHaveTextContent('SSH brute force');
    await user.click(within(dialog).getByRole('button', { name: /^delete$/i }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'Correlation rule delete failed: rule still in use',
    );
    expect(screen.getByRole('dialog', { name: /delete correlation rule/i })).toBeInTheDocument();
  });
});

describe('alertContextPills', () => {
  it('surfaces app, parser, log, server group, and origin context', () => {
    const alert: Alert = {
      id: 'alert-1',
      tenant_id: 'tenant-1',
      source: 'correlation',
      severity: 'high',
      title: 'IP behavior finding',
      state: 'open',
      opened_at: '2026-05-18T10:00:00Z',
      context: {
        event_type: 'anomaly.ip_behavior',
        app: 'Core Banking API',
        parser_profile: 'temenos-t24',
        source_file: '/opt/temenos/logs/access.log',
        server_group: 'Core Banking',
        country_code: 'NG',
        asn: 'AS12345',
      },
    };

    expect(alertContextPills(alert).map((pill) => `${pill.label}:${pill.value}`)).toEqual([
      'Signal:anomaly.ip_behavior',
      'App:Core Banking API',
      'Parser:temenos-t24',
      'Log:access.log',
      'Group:Core Banking',
      'Origin:NG / ASN AS12345',
    ]);
  });

  it('surfaces disposition decisions separately from state', () => {
    const alert: Alert = {
      id: 'alert-2',
      tenant_id: 'tenant-1',
      source: 'correlation',
      severity: 'critical',
      title: 'Emergency lockdown exception',
      state: 'resolved',
      opened_at: '2026-05-18T10:00:00Z',
      context: {},
      disposition: {
        value: 'accepted_risk',
        reason: 'business owner approved a time-boxed exception',
      },
    };

    expect(alertDispositionPill(alert)).toEqual({
      label: 'Disposition',
      value: 'Accepted risk',
      tone: 'warning',
    });
  });
});

describe('alertResolutionFacts', () => {
  it('shows correlation occurrence and notification timing', () => {
    const alert: Alert = {
      id: 'alert-phase5', tenant_id: 'tenant-1', source: 'correlation', severity: 'high',
      title: 'SSH brute force', state: 'open', opened_at: '2026-09-15T10:00:00Z',
      context: { occurrence_count: 8, first_seen_at: '2026-09-15T10:00:00Z', last_seen_at: '2026-09-15T10:01:00Z', last_notification_at: '2026-09-15T10:00:00Z' },
    };
    const facts = alertResolutionFacts(alert, 'credential', 'node-1', '203.0.113.25');
    expect(facts.map((fact) => fact.label)).toEqual(expect.arrayContaining(['Occurrences', 'First seen', 'Last seen', 'Last notification']));
    expect(facts.find((fact) => fact.label === 'Occurrences')?.value).toBe('8');
  });
});

describe('contextual alert review routes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.currentTenantId = 'tenant-1';
    mocks.currentRoles = ['operator'];
    mocks.tenantList = [{ id: 'tenant-1', name: 'Bank Tenant', created_at: '2026-01-01T00:00:00Z' }];
    mocks.listAlerts.mockResolvedValue(paginated([alertRow]));
    mocks.getAlert.mockResolvedValue(alertRow);
    mocks.listCorrelationRules.mockResolvedValue(paginated([ruleRow]));
    mocks.listSOCCases.mockResolvedValue(paginated([]));
    mocks.apiClient.getNode.mockReset().mockResolvedValue({ id: 'node-1', tenant_id: 'tenant-1', hostname: 'demo-system.local' });
  });

  it.each(['/nodes', '/security/network?tab=blocks', '/audit?q=a%26b&tag=one&tag=two&fromAlert=old&fromAlert=older#events'])('adds return context idempotently to %s', (destination) => {
    const id = 'alert /?&=+#é';
    const result = withAlertReturnContext(withAlertReturnContext(destination, id), id);
    const url = new URL(result, 'http://local');
    const original = new URL(destination, 'http://local');
    expect(url.searchParams.getAll('fromAlert')).toEqual([id]);
    expect(result).toContain(`fromAlert=${encodeURIComponent(id)}`);
    original.searchParams.delete('fromAlert');
    url.searchParams.delete('fromAlert');
    expect(url.href).toBe(original.href);
  });

  it('requests the newest activity first and keeps the Opened column', async () => {
    renderAlerts();
    await screen.findByRole('row', { name: /critical ssh burst/i });
    expect(mocks.listAlerts).toHaveBeenCalledWith(expect.objectContaining({
      sortBy: 'last_seen_at', sortOrder: 'desc',
    }));
    expect(screen.getByRole('columnheader', { name: 'Last seen' })).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'Opened' })).toBeInTheDocument();
  });

  it('resolves the recorded node to its system name in the summary card', async () => {
    mocks.listAlerts.mockResolvedValue({ data: [{ ...alertRow, node_id: 'node-1' }], total: 1 });
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    expect(await screen.findByText('demo-system.local')).toBeInTheDocument();
    expect(screen.getByText('Systems in evidence')).toBeInTheDocument();
  });

  it('opens resolved alert evidence without changing its disposition', async () => {
    mocks.listAlerts.mockResolvedValue(paginated([{ ...alertRow, state: 'resolved' }]));
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    expect(screen.getByText('Contributing events (1)')).toBeInTheDocument();
    expect(mocks.updateAlertDisposition).not.toHaveBeenCalled();
    expect(mocks.ackAlert).not.toHaveBeenCalled();
  });

  it('keeps a cited AI draft in the supervisor summary and includes it in a selected export', async () => {
    const user = userEvent.setup();
    mocks.currentRoles = ['admin'];
    mocks.apiClient.generateAlertAIReview.mockResolvedValueOnce({
      review: 'Observed an authentication failure [E1].', citations: ['E1'],
      reviewed: 1, retained: 1, model: 'gemini-test', withheld_findings: 1,
    });
    renderAlerts();

    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    const summary = screen.getByRole('region', { name: 'Supervisor review summary' });
    expect(within(summary).getByText('Analyst evidence and disposition')).toBeInTheDocument();
    const ai = within(summary).getByRole('region', { name: 'AI review summary' });
    await user.click(within(ai).getByRole('button', { name: 'Run AI Review' }));
    expect(await within(ai).findByText('Citations: E1')).toBeInTheDocument();
    expect(within(ai).getByRole('status')).toHaveTextContent('One Gemini finding was withheld');
    await user.click(within(ai).getByRole('checkbox', { name: 'Include the AI draft in PDF or HTML' }));

    await user.click(screen.getByRole('button', { name: 'Engineer view' }));
    expect(screen.queryByRole('button', { name: 'Run AI Review' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Supervisor review' }));
    expect(screen.getByRole('checkbox', { name: 'Include the AI draft in PDF or HTML' })).toBeChecked();

    await user.click(screen.getByRole('button', { name: 'Export forensic report' }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledWith(expect.any(Blob), 'control-one-alert-alert-1-forensic-report.html'));
    const blob = vi.mocked(saveBlob).mock.lastCall![0];
    const html = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error);
      reader.readAsText(blob);
    });
    expect(html).toContain('Observed an authentication failure [E1].');
    expect(html).toContain('One Gemini finding was withheld');
    expect(html).toContain('AI evidence citations: <a href="#E1">E1</a>');
  });

  it('keeps AI review available to operators without supervisor actions', async () => {
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    expect(screen.getByRole('button', { name: 'Engineer view' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(screen.getByRole('button', { name: 'AI review' }));
    expect(screen.getByRole('button', { name: 'Run AI Review' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve & close' })).not.toBeInTheDocument();
  });

  it('downloads a fresh forensic report with inert evidence and newest-first evidence', async () => {
    const current: Alert = {
      ...alertRow,
      source: 'ip_behavior',
      summary: 'The detector observed a known malicious source.',
      context: {
        confidence: 100, src_ip: '10.254.14.101', reasons: ['Threat intelligence match'],
        analyst_notes: [{ note: 'Verify against gateway logs' }],
        evidence_refs: [{ timestamp: '2026-06-07T23:59:00Z', type: 'web.request', request_id: 'test-request' }],
        contributing_events: [
          { timestamp: '2026-06-08T00:00:20Z', message: '<script>attack()</script>' },
          { timestamp: '2026-06-08T00:02:20Z', message: 'Newer event' },
          { message: 'Undated event' },
        ],
      },
      disposition: { value: 'true_positive', reason: 'Analyst reviewed source records' },
    };
    mocks.getAlert.mockResolvedValueOnce(current);
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    await user.click(screen.getByRole('button', { name: 'Export forensic report' }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledWith(expect.any(Blob), 'control-one-alert-alert-1-forensic-report.html'));
    expect(mocks.getAlert).toHaveBeenCalledWith('alert-1');
    const blob = vi.mocked(saveBlob).mock.lastCall![0];
    const html = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error);
      reader.readAsText(blob);
    });
    const report = new DOMParser().parseFromString(html, 'text/html');
    expect(report.querySelector('script')).toBeNull();
    expect(Array.from(report.querySelectorAll('h2'), (heading) => heading.textContent)).toEqual([
      'Alert Overview and Detection', 'Investigation Summary', 'Evidence Collection and Coverage',
      'Event Timeline', 'Correlation and Threat Analysis', 'AI Review and Analyst Findings',
      'Impact, Response, and Next Steps', 'Final Disposition and Export Record',
    ]);
    expect(report.body.textContent).not.toContain('Unavailable');
    expect(report.body.textContent).toContain('AI review: Not run.');

    expect(report.body.textContent).toContain('<script>attack()</script>');
    for (const text of ['100%', '10.254.14.101', 'Threat intelligence match', 'test-request', 'Bank Tenant', 'Analyst reviewed source records', 'Verify against gateway logs']) {
      expect(report.body.textContent).toContain(text);
    }
    expect(report.querySelector('ol')?.textContent).toMatch(/Contributing event 2.*Contributing event 1.*Alert opened.*Evidence reference 1/);
    expect(Array.from(report.querySelectorAll('h3[id^="E"]'), (heading) => heading.id)).toEqual(['E2', 'E1', 'E3']);
    expect(report.querySelector('a[href="#E2"]')?.textContent).toBe('Contributing event 2');
    expect(report.querySelector('#E2 + dl')?.textContent).toContain('Newer event');
    expect(JSON.parse(report.querySelector('pre')!.textContent!)).toEqual(current);
  });

  it.each([
    ['csv', 'text/csv'],
    ['json', 'application/json'],
    ['pdf', 'application/pdf'],
  ])('downloads forensic report as %s', async (format, mime) => {
    const current: Alert = {
      ...alertRow,
      context: {
        contributing_events: [{
          timestamp: '2026-06-08T00:00:20Z', source_event_id: '1005',
          message: '=2+2', event_id: 'event-1',
        }],
        evidence_refs: [{ request_id: 'req-1', path: '/some,"quoted"' }],
      },
    };
    mocks.getAlert.mockResolvedValueOnce(current);
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Export format' }), format);
    await user.click(screen.getByRole('button', { name: 'Export forensic report' }));
    await waitFor(() => expect(saveBlob).toHaveBeenCalledWith(
      expect.any(Blob), 'control-one-alert-alert-1-forensic-report.' + format,
    ));
    const blob = vi.mocked(saveBlob).mock.lastCall![0];
    expect(blob.type).toContain(mime);
    const data = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error);
      reader.readAsText(blob);
    });
    if (format === 'json') expect(JSON.parse(data)).toEqual(current);
    if (format === 'pdf') expect(data).toMatch(/^%PDF-/);
    if (format === 'csv') {
      expect(data).toContain('"alert summary"');
      expect(data).toContain('"contributing event"');
      expect(data).toContain('"evidence reference"');
      expect(data).toContain("\"'=2+2\"");
      expect(data).toContain('"/some,""quoted"""');
    }
  });

  it('does not download a report when the alert is no longer accessible', async () => {
    vi.mocked(saveBlob).mockClear();
    mocks.getAlert.mockRejectedValueOnce(new Error('Forbidden'));
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    await user.click(screen.getByRole('button', { name: 'Export forensic report' }));
    expect(await screen.findByText('Could not export the forensic report. Forbidden')).toHaveAttribute('role', 'alert');
    expect(saveBlob).not.toHaveBeenCalled();
  });

  it('resolves distinct contributing systems even for tenant-wide alerts', async () => {
    mocks.apiClient.getNode.mockImplementation(async (id: string) => ({ id, tenant_id: 'tenant-1', hostname: `${id}.local` }));
    mocks.listAlerts.mockResolvedValue({ data: [{ ...alertRow, context: { contributing_events: [{ node_id: 'alpha' }, { node_id: 'beta' }, { node_id: 'alpha' }] } }], total: 1 });
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    expect(await screen.findByText('alpha.local, beta.local')).toBeInTheDocument();
  });

  it('keeps the node ID when its name lookup fails', async () => {
    mocks.apiClient.getNode.mockRejectedValue(new Error('Unavailable'));
    mocks.listAlerts.mockResolvedValue({ data: [{ ...alertRow, node_id: 'missing-node' }], total: 1 });
    const user = userEvent.setup();
    renderAlerts();
    await user.click(await screen.findByRole('button', { name: /review alert critical ssh burst/i }));
    expect(await screen.findByText('missing-node (name unavailable)')).toBeInTheDocument();
  });
	it('opens the exact IP lifecycle and carries host, user, and time into access review', () => {
		const alert: Alert = {
			id: 'alert-1', tenant_id: 'tenant-1', node_id: 'node-1', source: 'correlation', severity: 'high',
			title: 'SSH brute force', state: 'open', opened_at: '2026-09-16T10:00:00Z',
			context: { src_ip: '203.0.113.25', user_name: 'root', first_seen_at: '2026-09-16T10:00:01Z', last_seen_at: '2026-09-16T10:00:20Z' },
		};
		expect(alertInvestigationRoute(alert)).toBe('/investigate/ip/203.0.113.25?audit=1&fromAlert=alert-1');
		const access = new URL(`http://local${alertAccessReviewRoute(alert)}`);
		expect(access.pathname).toBe('/access');
		expect(Object.fromEntries(access.searchParams)).toEqual({
			node_id: 'node-1', user: 'root', from: '2026-09-16T10:00:01Z', to: '2026-09-16T10:00:20Z', alert_id: 'alert-1', fromAlert: 'alert-1',
		});
	});

	it('falls back to the alert lifecycle when no stronger entity is present', () => {
		const alert: Alert = { id: 'alert-2', tenant_id: 'tenant-1', source: 'correlation', severity: 'medium', title: 'Signal', state: 'open', opened_at: '2026-09-16T10:00:00Z', context: {} };
		expect(alertInvestigationRoute(alert)).toBe('/investigate/alert/alert-2?fromAlert=alert-2');
	});
});
