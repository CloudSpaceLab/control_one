import { useEffect, useState } from 'react';
import { useApiClient } from '@/hooks/useApiClient';
import { isRelevantLinuxActivity, linuxActivityScope } from '@/lib/relatedLinuxActivity';
import type { Alert, TelemetryLog } from '@/lib/api';

export function RelatedLinuxActivity({ alert }: { alert: Alert }): JSX.Element | null {
  const client = useApiClient();
  const { linuxAuth, query } = linuxActivityScope(alert);
  const node = query?.node_id, since = query?.since, until = query?.until;
  const [result, setResult] = useState<{ data: TelemetryLog[]; total: number }>();
  const [failure, setFailure] = useState(false);
  useEffect(() => {
    if (!linuxAuth || !node || !since || !until || !alert.tenant_id) return;
    let active = true;
    setResult(undefined); setFailure(false);
    void client.listTelemetryLogs({ tenant_id: alert.tenant_id, node_id: node, since, until, limit: 200 })
      .then(response => { if (active) setResult({ data: response.data ?? [], total: response.pagination.total }); })
      .catch(() => { if (active) setFailure(true); });
    return () => { active = false; };
  }, [client, alert.id, alert.tenant_id, linuxAuth, node, since, until]);
  if (!linuxAuth) return null;
  const relevant = (result?.data ?? []).filter(isRelevantLinuxActivity).sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
  return <section aria-label="Related Linux login activity" className="rounded-lg border border-border-subtle bg-surface p-3 text-xs text-text-secondary">
    <h4 className="mb-2 text-sm font-medium text-foreground">Related Linux login activity</h4>
    <p>Same server, five minutes before and after the latest contributing event. Nearby records are context, not proof of a connection.</p>
    <p>File log timestamps may reflect collection time; the original time can appear in the log text. Collection coverage is not verified.</p>
    {!query ? <p>Data unavailable: the tenant, server, or event time is not uniquely known.</p>
      : failure ? <p>Data unavailable: related telemetry could not be loaded.</p>
      : !result ? <p>Loading related telemetry…</p>
      : <>
        {result.total > 200 ? <p>Only the newest 200 returned records were checked; matching activity may be missing.</p> : null}
        {relevant.length === 0 ? <p>No matching retained login activity found in the returned records. This does not establish that no activity occurred.</p> :
          <ol className="max-h-56 space-y-2 overflow-y-auto">{relevant.map(log => <li key={log.id} className="rounded-md border border-border-subtle bg-elevated p-2">
            <p>{new Date(log.timestamp).toLocaleString()} · {log.log_source || 'Source unavailable'} · Telemetry reference: {log.id}</p>
            <p>{log.log_message}</p>
          </li>)}</ol>}
      </>}
  </section>;
}
