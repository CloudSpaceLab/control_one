import { useCallback, useEffect, useMemo, useState } from 'react';
import { Boxes, ClipboardCheck, DownloadCloud, Package, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { Alert, Loader } from '@/components/kit';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { NodeAssessmentEvidence } from '@/features/patch-management/NodeAssessmentEvidence';
import { PatchVerificationEvidence } from '@/features/patch-management/PatchVerificationEvidence';
import { UpdateCandidateEvidence } from '@/features/patch-management/UpdateCandidateEvidence';
import { useApiClient } from '@/hooks/useApiClient';
import { formatTs } from '@/lib/format';
import '@/styles/server-workspace.css';

const pageSize = 20;

export function ServerPackages({ nodeId }: { nodeId: string }) {
  const api = useApiClient();
  const [snapshot, setSnapshot] = useState<Awaited<ReturnType<typeof api.listNodePackages>>>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [hideSystem, setHideSystem] = useState(true);
  const [visible, setVisible] = useState(pageSize);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setSnapshot(await api.listNodePackages(nodeId));
      setError('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not load package inventory.');
    } finally {
      setLoading(false);
    }
  }, [api, nodeId]);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 30_000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const { filtered, total, systemCount, sources } = useMemo(() => {
    const packages = snapshot?.data ?? [];
    const needle = query.trim().toLowerCase();
    const sourceCounts = new Map<string, number>();
    let systemCount = 0;
    const filtered = packages.filter((item) => {
      sourceCounts.set(item.source, (sourceCounts.get(item.source) ?? 0) + 1);
      if (item.is_system) systemCount++;
      return (!hideSystem || !item.is_system) && (
        !needle || [item.name, item.version, item.source].some((value) => value.toLowerCase().includes(needle))
      );
    });
    const sources = [...sourceCounts].sort((a, b) => b[1] - a[1]);
    return { filtered, total: packages.length, systemCount, sources };
  }, [snapshot, query, hideSystem]);

  const filter = (updates = false) => <label className="sw-search">
    <Search size={17} aria-hidden="true" />
    <span className="sr-only">{updates ? 'Filter update candidates' : 'Filter packages'}</span>
    <input type="search" value={query} placeholder={updates ? 'Search candidate names' : 'Search name, version, or source'} onChange={(event) => {
      setQuery(event.target.value);
      setVisible(pageSize);
    }} />
  </label>;

  return <section className="sw-workspace" aria-label="Server Packages">
    <header className="sw-brief">
      <div className="sw-brief-top">
        <div className="sw-brief-title">
          <div className="sw-brief-kicker"><Package size={16} aria-hidden="true" /> Software inventory</div>
          <h2>Packages</h2>
        </div>
        <Button variant="secondary" className="sw-hero-button" onClick={() => void refresh()} loading={loading}>
          <RefreshCw aria-hidden="true" /> {loading ? 'Refreshing…' : 'Refresh inventory'}
        </Button>
      </div>
      <dl className="sw-scope sw-summary-metrics">
        <div><dt>Application packages</dt><dd>{snapshot ? total - systemCount : '—'}</dd></div>
        <div><dt>System packages</dt><dd>{snapshot ? systemCount : '—'}</dd></div>
        <div><dt>Inventory sources</dt><dd>{snapshot ? sources.length : '—'} {sources[0] && <span>· {sources[0][0]}</span>}</dd></div>
      </dl>
    </header>

    {error && <div className="sw-workspace-error"><Alert variant="critical" title="Could not refresh packages">{error}</Alert></div>}
    <Tabs defaultValue="installed" className="sw-main sw-workspace-body">
      <TabsList className="sw-tabs" aria-label="Package sections">
        <TabsTrigger value="installed"><Boxes aria-hidden="true" /> Installed</TabsTrigger>
        <TabsTrigger value="assessment"><ClipboardCheck aria-hidden="true" /> Assessment</TabsTrigger>
        <TabsTrigger value="updates"><DownloadCloud aria-hidden="true" /> Updates</TabsTrigger>
        <TabsTrigger value="verification"><ShieldCheck aria-hidden="true" /> Verification</TabsTrigger>
      </TabsList>
      <TabsContent value="installed" className="sw-pane">
        <section className="sw-content">
          <header className="sw-section-heading">
            <h3>Installed packages</h3>
            {snapshot && <span aria-live="polite">{filtered.length.toLocaleString()} of {total.toLocaleString()}</span>}
          </header>
          <div className="sw-filter-bar">
            {filter()}
            <label className="sw-check"><input type="checkbox" checked={hideSystem} onChange={(event) => {
              setHideSystem(event.target.checked);
              setVisible(pageSize);
            }} /> Hide system packages</label>
          </div>
          {loading && !snapshot ? <Loader label="Loading package inventory…" />
            : snapshot && total === 0 ? <Alert variant="info" title="No package inventory yet">
              The agent has not uploaded a package list for this host. The first full sync runs within 24 hours of enrollment, or sooner when the agent detects inventory changes.
            </Alert>
            : snapshot && filtered.length === 0 ? <p className="sw-muted">No packages match the current filters.</p>
            : filtered.length > 0 && <>
              <div className="sw-table-scroll" role="region" aria-label="Installed package table" tabIndex={0}>
                <table className="sw-table">
                  <thead><tr><th scope="col">Name</th><th scope="col">Version</th><th scope="col">Source</th><th scope="col">Architecture</th><th scope="col">Installed</th></tr></thead>
                  <tbody>{filtered.slice(0, visible).map((item) => <tr key={[item.name, item.version, item.source, item.arch].join('|')}>
                    <th scope="row">{item.name}</th>
                    <td className="sw-table-version">{item.version}</td>
                    <td><span className="sw-badge">{item.source}</span></td>
                    <td>{item.arch ?? '—'}</td>
                    <td>{item.installed_at ? formatTs(item.installed_at) : '—'}</td>
                  </tr>)}</tbody>
                </table>
              </div>
              {filtered.length > visible && <div className="sw-more">
                <span>Showing {visible} of {filtered.length} matches</span>
                <Button variant="secondary" onClick={() => setVisible(visible + pageSize)}>Show more packages</Button>
              </div>}
            </>}
        </section>
      </TabsContent>
      <TabsContent value="assessment" className="sw-pane sw-content">
        {loading && !snapshot ? <Loader label="Loading assessment…" /> : <NodeAssessmentEvidence assessment={snapshot?.assessment} loadFailed={!!error} />}
      </TabsContent>
      <TabsContent value="updates" className="sw-pane sw-content">
        {loading && !snapshot ? <Loader label="Loading update candidates…" /> : !error && <>
          <div className="sw-filter-bar">{filter(true)}</div>
          <UpdateCandidateEvidence records={snapshot?.update_candidates ?? []} query={query} />
        </>}
      </TabsContent>
      <TabsContent value="verification" className="sw-pane sw-content">
        {loading && !snapshot ? <Loader label="Loading patch verification…" /> : !error && <PatchVerificationEvidence records={snapshot?.patch_verifications ?? []} health={snapshot?.patch_health} />}
      </TabsContent>
    </Tabs>
  </section>;
}
