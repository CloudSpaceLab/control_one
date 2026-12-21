import { useEffect, useId, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Download, FileText, RefreshCw } from 'lucide-react';
import { Button } from '../components/ui/button';
import {
  Alert,
  Chart,
  DataTable,
  EmptyState,
  EntityChip,
  ExpandableCode,
  KpiTile,
  Panel,
  SectionHeader,
  SelectField,
  StatusTag,
  type StateTone,
} from '../components/kit';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/tabs';
import { Input } from '../components/ui/input';
import { Label } from '../components/ui/label';
import { useAuditLogs } from '../hooks/useAuditLogs';
import { useTenants } from '../hooks/useTenants';
import { useTenant } from '../providers/TenantProvider';
import { classifyValue } from '../lib/entity';
import type { AuditLog } from '../lib/api';
import type { ColumnDef } from '@tanstack/react-table';
import { AuditReports } from './AuditReports';

type AuditTab = 'logs' | 'reports';

const AUDIT_TABS = ['logs', 'reports'] as const;

function auditTabFromParams(params: URLSearchParams): AuditTab {
  const value = params.get('tab');
  return AUDIT_TABS.includes(value as AuditTab) ? (value as AuditTab) : 'logs';
}

function formatDate(value?: string): string {
  if (!value) return 'N/A';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString();
}

function formatRelativeTime(value?: string): string {
  if (!value) return 'N/A';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  const diff = Date.now() - parsed.getTime();
  const m = Math.floor(diff / 60_000);
  if (m < 1) return 'Just now';
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(diff / 3_600_000);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(diff / 86_400_000);
  if (d < 7) return `${d}d ago`;
  return parsed.toLocaleDateString();
}

function actionTone(action: string): StateTone {
  if (action.includes('.delete') || action.includes('.error') || action.includes('.failed')) return 'critical';
  if (action.includes('.create') || action.includes('.success') || action.includes('.succeeded')) return 'healthy';
  if (action.includes('.update')) return 'info';
  return 'unknown';
}

function exportToCSV(logs: AuditLog[], filename: string): void {
  const headers = ['Event ID', 'Timestamp', 'Actor Type', 'Actor ID', 'Action', 'Resource Type', 'Resource ID', 'Tenant ID', 'Metadata'];
  const rows = logs.map((log) => [
    log.id,
    log.created_at,
    log.actor_type,
    log.actor_id || '',
    log.action,
    log.resource_type,
    log.resource_id || '',
    log.tenant_id || '',
    JSON.stringify(log.metadata || {}),
  ]);
  const csv = [headers.join(','), ...rows.map((row) => row.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function Audit(): JSX.Element {
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = useState<AuditTab>(() => auditTabFromParams(params));
  const [selectedTenant, setSelectedTenant] = useState<string | undefined>();
  const [actorTypeFilter, setActorTypeFilter] = useState('');
  const [actionFilter, setActionFilter] = useState(() => params.get('action') === 'identity.execution_authority.check' ? 'identity.execution_authority.check' : '');
  const [resourceTypeFilter, setResourceTypeFilter] = useState('');
  const [auditScope, setAuditScope] = useState<'tenant' | 'global_identity'>(() => params.get('scope') === 'global_identity' ? 'global_identity' : 'tenant');
  const [search, setSearch] = useState(() => params.get('q') ?? '');
  const [limit] = useState(100);
  const [offset, setOffset] = useState(0);

  const { currentTenantId } = useTenant();
  const { data: tenants } = useTenants();
  const auditTenantId = selectedTenant ?? currentTenantId ?? undefined;
  const { data: logs, loading, error, errorStatus, pagination, reload } = useAuditLogs({
    scope: auditScope,
    tenant_id: auditScope === 'global_identity' ? undefined : auditTenantId,
    actor_type: actorTypeFilter || undefined,
    action: actionFilter || undefined,
    resource_type: resourceTypeFilter || undefined,
    resource_id: exactResourceID(search),
    limit,
    offset,
  });

  useEffect(() => {
    const next = auditTabFromParams(params);
    setTab((current) => (current === next ? current : next));
  }, [params]);

  const onTabChange = (value: string) => {
    if (!AUDIT_TABS.includes(value as AuditTab)) return;
    const next = value as AuditTab;
    setTab(next);
    const updated = new URLSearchParams(params);
    if (next === 'logs') updated.delete('tab');
    else updated.set('tab', next);
    setParams(updated, { replace: true });
  };

  const uniqueActions = useMemo(() => {
    const a = new Set<string>();
    if (actionFilter) a.add(actionFilter);
    logs.forEach((l) => a.add(l.action));
    return Array.from(a).sort();
  }, [logs, actionFilter]);

  const uniqueResourceTypes = useMemo(() => {
    const t = new Set<string>();
    logs.forEach((l) => t.add(l.resource_type));
    return Array.from(t).sort();
  }, [logs]);

  const columns = useMemo<ColumnDef<AuditLog>[]>(() => [
    {
      accessorKey: 'created_at',
      header: 'When',
      cell: ({ getValue }) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs tabular-nums">{formatDate(getValue() as string)}</span>
          <span className="text-[0.65rem] text-text-muted">{formatRelativeTime(getValue() as string)}</span>
        </div>
      ),
    },
    {
      id: 'actor',
      header: 'Actor',
      cell: ({ row }) => (
        <div className="inline-flex items-center gap-2">
          <StatusTag tone={row.original.actor_type === 'system' ? 'info' : 'healthy'}>
            {row.original.actor_type}
          </StatusTag>
          {row.original.actor_id && (
            <span className="font-mono text-[0.65rem] text-text-muted">
              {row.original.actor_id.slice(0, 8)}...
            </span>
          )}
        </div>
      ),
    },
    {
      accessorKey: 'action',
      header: 'Action',
      cell: ({ getValue }) => {
        const a = getValue() as string;
        return <StatusTag tone={actionTone(a)} className="font-mono">{a}</StatusTag>;
      },
    },
    {
      id: 'resource',
      header: 'Resource',
      cell: ({ row }) => {
        const id = row.original.resource_id;
        const det = id && !['user', 'identity'].includes(row.original.resource_type) ? classifyValue(id) : { type: 'unknown' as const };
        return (
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs text-text-secondary">{row.original.resource_type}</span>
            {id && det.type !== 'unknown' ? (
              <EntityChip type={det.type} value={id} />
            ) : id ? (
              <code title={id} className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[0.7rem] text-text-secondary">
                {id.length > 20 ? `${id.slice(0, 20)}...` : id}
              </code>
            ) : null}
          </div>
        );
      },
    },
    {
      id: 'metadata',
      header: 'Details',
      cell: ({ row }) =>
        row.original.metadata && Object.keys(row.original.metadata).length > 0 ? (
          <ExpandableCode label="View metadata" content={JSON.stringify(row.original.metadata, null, 2)} />
        ) : (
          <span className="text-text-muted">N/A</span>
        ),
    },
  ], []);

  const filtered = useMemo(() => logs.filter((log) => matchesAuditSearch(log, search)), [logs, search]);

  const userCount = logs.filter((l) => l.actor_type === 'user').length;
  const systemCount = logs.filter((l) => l.actor_type === 'system').length;
  const globalDenied = auditScope === 'global_identity' && errorStatus === 403;
  const auditUnavailable = Boolean(error) && !loading;
  const currentPage = Math.floor(offset / limit) + 1;
  const auditTableEyebrow = auditUnavailable
    ? 'AUDIT LOG / unavailable'
    : `AUDIT LOG / ${filtered.length} of ${pagination.total}`;
  const exportFilename = `audit-logs-page-${currentPage}-${new Date().toISOString().split('T')[0]}.csv`;

  const actionBarData = useMemo(() => {
    const counts: Record<string, number> = {};
    logs.forEach((l) => { counts[l.action] = (counts[l.action] ?? 0) + 1; });
    const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 8);
    return {
      labels: sorted.map(([k]) => k),
      datasets: [{
        label: 'Events',
        data: sorted.map(([, v]) => v),
        backgroundColor: 'var(--state-info)',
        borderRadius: 4,
      }],
    };
  }, [logs]);

  return (
    <div className="flex flex-col gap-5">
      <SectionHeader
        eyebrow="POSTURE / AUDIT"
        title="Audit trail"
        description="Who did what, when. Full record for SOC 2, ISO 27001, and incident review."
        actions={
          <>
            <Button variant="secondary" size="md" onClick={reload} loading={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> {loading ? 'Refreshing…' : 'Refresh'}
            </Button>
            <Button
              variant="primary"
              size="md"
              onClick={() => exportToCSV(filtered, exportFilename)}
              disabled={filtered.length === 0 || loading || auditUnavailable}
              aria-label="Export current audit page as CSV"
            >
              <Download className="h-4 w-4" /> Export page CSV
            </Button>
          </>
        }
      />

      <Tabs value={tab} onValueChange={onTabChange}>
        <TabsList>
          <TabsTrigger value="logs">Audit Log</TabsTrigger>
          <TabsTrigger value="reports">Reports</TabsTrigger>
        </TabsList>

        <TabsContent value="logs" className="mt-4 flex flex-col gap-5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <KpiTile label="TOTAL EVENTS" value={auditUnavailable ? 'N/A' : pagination.total.toLocaleString()} tone="brand" />
            <KpiTile label="USER ACTIONS" value={auditUnavailable ? 'N/A' : userCount} tone="healthy" />
            <KpiTile label="SYSTEM EVENTS" value={auditUnavailable ? 'N/A' : systemCount} tone="info" />
          </div>

          {logs.length > 0 && (
            <Panel padding="md" eyebrow="ANALYTICS" title="Top actions by volume">
              <Chart
                kind="bar"
                height={180}
                data={actionBarData}
                options={{
                  indexAxis: 'y' as const,
                  plugins: { legend: { display: false } },
                  scales: {
                    x: { grid: { color: 'var(--border-subtle)' } },
                    y: { ticks: { font: { size: 10, family: 'monospace' } } },
                  },
                }}
              />
            </Panel>
          )}

          <Panel padding="md" eyebrow="FILTERS" title="Refine">
            <div className="mb-4 space-y-2">
              <label className="text-sm" htmlFor="audit-scope">Audit scope</label>
              <select id="audit-scope" className="block rounded-lg border border-border-subtle bg-surface p-2 text-sm" value={auditScope} onChange={e => {setAuditScope(e.target.value as 'tenant' | 'global_identity'); setOffset(0);setActionFilter('');setResourceTypeFilter('');setSearch('');}}>
                <option value="tenant">Tenant activity</option>
                <option value="global_identity">Global identity &amp; roles</option>
              </select>
              {auditScope === 'global_identity' && <p className="text-sm text-text-secondary">Current global administrator access required. Includes retained role-source reviews and atomic before/after evidence. Export covers the current filtered page.</p>}
              {auditScope === 'global_identity' && actionFilter === 'identity.execution_authority.check' && <p role="note" className="text-sm text-text-secondary">Provider decisions are historical snapshots. An allowed snapshot does not prove local authorization, installation or promotion; denied checks prevent using that provider decision. No entries means no retained matching evidence, not that execution is allowed.</p>}
            </div>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
              {auditScope === 'tenant' && <FilterSelect
                label="Tenant"
                value={auditTenantId ?? ''}
                onChange={(v) => { setSelectedTenant(v || undefined); setOffset(0); }}
                options={[
                  ...(auditTenantId ? [] : [{ label: 'Select tenant', value: '' }]),
                  ...tenants.map((t) => ({ label: t.name, value: t.id })),
                ]}
              />}
              <FilterSelect
                label="Actor type"
                value={actorTypeFilter}
                onChange={(v) => { setActorTypeFilter(v); setOffset(0); }}
                options={[
                  { label: 'All types', value: '' },
                  { label: 'User', value: 'user' },
                  { label: 'System', value: 'system' },
                ]}
              />
              <FilterSelect
                label="Action"
                value={actionFilter}
                onChange={(v) => { setActionFilter(v); setOffset(0); }}
                options={[
                  { label: 'All actions', value: '' },
                  ...uniqueActions.map((a) => ({ label: a, value: a })),
                ]}
              />
              <FilterSelect
                label="Resource"
                value={resourceTypeFilter}
                onChange={(v) => { setResourceTypeFilter(v); setOffset(0); }}
                options={[
                  { label: 'All resources', value: '' },
                  ...uniqueResourceTypes.map((t) => ({ label: t, value: t })),
                ]}
              />
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="audit-search">Search</Label>
                <Input
                  id="audit-search"
                  placeholder="action, resource id..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
            </div>
          </Panel>

          {error && (
            <Alert
              variant="critical"
              title={globalDenied ? "Global audit access restricted" : "Audit trail unavailable"}
              actions={globalDenied ? undefined :
                <Button variant="outline" size="sm" onClick={reload} disabled={loading}>
                  Retry
                </Button>
              }
            >
              {error}
            </Alert>
          )}

          <Panel
            padding="sm"
            tone="inset"
            eyebrow={auditTableEyebrow}
            title="Entries"
          >
            <DataTable
              columns={columns}
              rows={filtered}
              rowKey={(r) => r.id}
              loading={loading}
              compact
              empty={
                auditUnavailable ? (
                  <EmptyState
                    icon={<FileText />}
                    title={globalDenied ? "Global audit access restricted" : "Audit trail unavailable"}
                    description={globalDenied ? "Use an authorized global administrator account. Tenant permissions do not grant global identity access." : "Audit entries could not be loaded for the selected scope."}
                  />
                ) : (
                  <EmptyState
                    icon={<FileText />}
                    title="No audit entries"
                    description="No events match the current filters."
                  />
                )
              }
            />
            {!auditUnavailable ? (
              <div className="flex items-center justify-between gap-2 border-t border-border-subtle p-3">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setOffset(Math.max(0, offset - limit))}
                  disabled={offset === 0 || loading}
                >
                  Previous
                </Button>
                <span className="font-mono text-xs text-text-muted">
                  Page {currentPage} of {Math.ceil(pagination.total / limit) || 1}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => setOffset(offset + limit)}
                  disabled={offset + limit >= pagination.total || loading}
                >
                  Next
                </Button>
              </div>
            ) : (
              <div className="border-t border-border-subtle p-3 text-xs text-text-muted">
                Pagination unavailable until audit entries reload.
              </div>
            )}
          </Panel>
        </TabsContent>

        <TabsContent value="reports" className="mt-4">
          <AuditReports />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function exactResourceID(search: string): string | undefined {
  const value = search.trim();
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
    ? value
    : undefined;
}

export function matchesAuditSearch(log: AuditLog, search: string): boolean {
  const q = search.trim().toLowerCase();
  if (!q) return true;
  return [
    log.action,
    log.resource_type,
    log.resource_id ?? '',
    log.actor_id ?? '',
    JSON.stringify(log.metadata ?? {}),
  ].some((value) => value.toLowerCase().includes(q));
}

function FilterSelect({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: { label: string; value: string }[];
}) {
  const id = useId();
  return (
    <SelectField
      id={id}
      label={label}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    >
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </SelectField>
  );
}
