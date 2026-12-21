import { useEffect, useMemo, useState } from 'react';
import { Activity, ClipboardList, Radar, ShieldCheck } from 'lucide-react';
import { Alert, Loader } from '@/components/kit';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { NodePatchAssessmentNotice } from '@/features/patch-management/PatchAssessmentViews';
import { useApiClient } from '@/hooks/useApiClient';
import type { NodeHealthScore, Recommendation } from '@/lib/api';
import '@/styles/server-workspace.css';

export function ServerRecommendations({ nodeId, tenantId, health }: { nodeId: string; tenantId: string; health: NodeHealthScore | null }) {
  const api = useApiClient();
  const [recommendations, setRecommendations] = useState<Recommendation[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadFailed(false);
    setRecommendations([]);
    api.listRecommendations(tenantId)
      .then((response) => {
        if (!cancelled) {
          setRecommendations((response.data ?? []).filter((item) => !item.evidence?.node_id || item.evidence.node_id === nodeId));
        }
      })
      .catch(() => { if (!cancelled) setLoadFailed(true); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [api, nodeId, tenantId]);

  const signals = useMemo(() => {
    const values = health?.components as Record<string, unknown> | undefined;
    return Object.entries((values?.breakdown ?? values ?? {}) as Record<string, unknown>)
      .filter((item): item is [string, number] => typeof item[1] === 'number')
      .sort((a, b) => a[1] - b[1])
      .slice(0, 5);
  }, [health]);

  return <section className="sw-workspace" aria-label="Server Recommendations">
    <header className="sw-brief">
      <div className="sw-brief-top">
        <div className="sw-brief-title">
          <div className="sw-brief-kicker"><Radar size={16} aria-hidden="true" /> Server posture</div>
          <h2>Recommendations</h2>
        </div>
      </div>
      <dl className="sw-scope sw-summary-metrics sw-two-metrics">
        <div><dt>Open recommendations</dt><dd>{loading || loadFailed ? '—' : recommendations.length}</dd></div>
        <div><dt>Contributing signals shown</dt><dd>{signals.length || '—'}</dd></div>
      </dl>
    </header>

    <Tabs defaultValue="recommendations" className="sw-main sw-workspace-body">
      <TabsList className="sw-tabs" aria-label="Recommendation sections">
        <TabsTrigger value="recommendations"><ClipboardList aria-hidden="true" /> Recommendations</TabsTrigger>
        <TabsTrigger value="patch"><ShieldCheck aria-hidden="true" /> Patch evidence</TabsTrigger>
      </TabsList>
      <TabsContent value="recommendations" className="sw-pane">
        <div className="sw-recommendation-grid">
          <section className="sw-content">
            <header className="sw-section-heading"><h3>Open recommendations</h3></header>
            {loading ? <Loader label="Loading recommendations…" />
              : loadFailed ? <Alert variant="warning" title="Recommendations unavailable">Recommendations could not be loaded. Review patch coverage separately.</Alert>
              : recommendations.length === 0 ? <p className="sw-muted">No open recommendations matched this server. Assessment coverage and patch verification are available under Patch evidence.</p>
              : <ul className="sw-recommendation-list">{recommendations.map((item, index) => <li key={item.title + ':' + index}>
                <h4>{item.title}</h4><p>{item.rationale}</p>
              </li>)}</ul>}
          </section>
          <aside className="sw-content sw-signals" aria-label="Contributing health signals">
            <header className="sw-section-heading"><h3><Activity size={16} aria-hidden="true" /> Health signals</h3></header>
            {signals.length ? <dl>{signals.map(([key, penalty]) => <div key={key}>
              <dt>{key.replace(/[_-]+/g, ' ')}</dt><dd>{penalty.toFixed(1)}</dd>
            </div>)}</dl> : <p className="sw-muted">No predictive signals available.</p>}
          </aside>
        </div>
      </TabsContent>
      <TabsContent value="patch" className="sw-pane sw-content"><NodePatchAssessmentNotice nodeId={nodeId} /></TabsContent>
    </Tabs>
  </section>;
}
