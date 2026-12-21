import { useEffect, useState } from 'react';
import { useApiClient } from '@/hooks/useApiClient';
import { isRelevantWindowsActivity, windowsActivityScope } from '@/lib/relatedWindowsActivity';
import type { Alert } from '@/lib/api';

export function RelatedWindowsActivity({ alert }: { alert: Alert }): JSX.Element | null {
  const client = useApiClient();
  const { biometric, query } = windowsActivityScope(alert);
  const node = query?.node_id, since = query?.since, until = query?.until;
  const [result, setResult] = useState<{ data: Awaited<ReturnType<typeof client.listTelemetryLogs>>['data']; total: number }>();
  const [failure, setFailure] = useState('');
  useEffect(() => {
    if (!biometric || !node || !since || !until || !alert.tenant_id) return;
    let active = true;
    setResult(undefined); setFailure('');
    Promise.resolve().then(() => Promise.all(['Security', 'Microsoft-Windows-Biometrics/Operational'].map(log_source =>
      client.listTelemetryLogs({ tenant_id: alert.tenant_id, node_id: node, since, until, log_source, limit: 200 }))))
      .then(responses => { if (active) setResult({
        data: responses.flatMap(response => response.data ?? []).sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp)),
        total: Math.max(...responses.map(response => response.pagination.total)),
      }); })
      .catch(() => { if (active) setFailure('Related telemetry could not be loaded.'); });
    return () => { active = false; };
  }, [client, alert.id, alert.tenant_id, biometric, node, since, until]);
  if (!biometric) return null;
  const relevant = (result?.data ?? []).filter(isRelevantWindowsActivity);
  return <section aria-label="Related Windows activity" className="rounded-lg border border-border-subtle bg-surface p-3 text-xs text-text-secondary">
    <h4 className="mb-2 text-sm font-medium text-foreground">Related Windows activity</h4>
    <p>Same server, five minutes before and after the latest contributing event. Nearby records are context, not proof of a connection.</p>
    {!query ? <p>Data unavailable: the tenant, server, or event time is not uniquely known.</p>
      : failure ? <p>{failure}</p>
      : !result ? <p>Loading related telemetry…</p>
      : <>
        <p>{result.total > 200 ? 'Results are limited to the newest 200 records per Windows channel; matching activity may be missing.' : 'Only retained telemetry is shown; collection and source completeness are not verified.'}</p>
        {relevant.length === 0 ? <p>No matching retained biometric or Windows login events found in the returned records.</p> :
          <ol className="max-h-56 space-y-2 overflow-y-auto">{relevant.map(log => <li key={log.id} className="rounded-md border border-border-subtle bg-elevated p-2">
            <p>{new Date(log.timestamp).toLocaleString()} · {log.labels?.['control_one.windows.channel'] || log.log_source || 'Source unavailable'}</p>
            <p>Event ID: {log.labels?.['control_one.windows.event_id'] || 'Unavailable'} · Record ID: {log.labels?.['control_one.windows.record_id'] || 'Unavailable'} · Telemetry reference: {log.id}</p>
            <p>{log.log_message}</p>
          </li>)}</ol>}
      </>}
  </section>;
}
