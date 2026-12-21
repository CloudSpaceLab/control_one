import { useEffect, useState } from 'react';
import { Activity, ArrowUpRight, Check, ChevronRight, ClipboardCheck, Download, FolderSearch, Plus, Layers, Radar, RefreshCw, ScanLine, Server, Trash2 } from 'lucide-react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { useApiClient } from '@/hooks/useApiClient';
import { assessmentLabel, forensicReportModes, unknownAssessment, type ForensicReportMode, type InvestigationAction, type InvestigationAssessment, type ServerEvidence, type ServerInvestigation } from './types';
import '@/styles/server-workspace.css';
import { EvidenceCustody } from './EvidenceCustody';

function localInput(date: Date) {
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

function displayDate(value: string) {
  return new Date(value).toLocaleString(undefined, {
    day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit',
  });
}

const evidencePageSize = 12;
const investigationStatuses = ['Draft', 'Pending supervisor review', 'Returned', 'Approved'] as const;
const investigationPageSize = 15;

function investigationTitle(item: ServerInvestigation['document']) {
  return item.title || 'Investigation ' + item.id.slice(0, 8);
}

function EvidenceList({ title, records, selected, onChange }: {
  title: string;
  records: ServerEvidence[];
  selected: string[];
  onChange?: (ids: string[]) => void;
}) {
  const [visibleCount, setVisibleCount] = useState(evidencePageSize);
  return <section className="sw-content">
    <header className="sw-section-heading">
      <h3>{title}</h3>
      <span>{records.length} {records.length === 1 ? 'record' : 'records'}</span>
    </header>
    {records.length === 0 && <p className="sw-muted">No records in this snapshot.</p>}
    {records.length > 0 && <div className="sf-evidence-list">
      {records.slice(0, visibleCount).map((record) => {
        const cited = selected.includes(record.id);
        const source = record.source.split(' / ').join(' · ');
        const excerpt = record.summary.trim().split(/\r?\n/, 1)[0];
        return <article key={record.id} className="sf-evidence-row">
          <details>
            <summary>
              <span className="sf-evidence-icon"><ChevronRight size={16} aria-hidden="true" /></span>
              <span className="sf-evidence-label">
                <strong>{excerpt || source}</strong>
                <span>{source} <span aria-hidden="true">·</span> <time dateTime={record.observed_at}>{displayDate(record.observed_at)}</time></span>
              </span>
            </summary>
            <div className="sf-record-body">
              <p className="sf-record-id">Record {record.id}</p>
              {record.windows && <dl className="sf-record-id grid gap-1">
                <div><dt className="inline font-medium">Windows Event ID </dt><dd className="inline">{record.windows.event_id ?? 'Unavailable'}</dd></div>
                <div><dt className="inline font-medium">Windows Record ID </dt><dd className="inline">{record.windows.record_id ?? 'Unavailable'}</dd></div>
                <div><dt className="inline font-medium">Windows source timestamp (UTC) </dt><dd className="inline break-all">{record.windows.timestamp ?? 'Unavailable'}</dd></div>
              </dl>}
              <p className="sf-record-text">{record.summary}</p>
            </div>
          </details>
          {onChange ? <label className="sf-cite">
            <input type="checkbox" checked={cited} aria-label={'Cite record ' + (record.id.startsWith('connection:') ? record.id.slice('connection:'.length, 'connection:'.length + 8) : record.id.slice(0, 8))} onChange={(event) => onChange(
              event.target.checked ? [...selected, record.id] : selected.filter((id) => id !== record.id),
            )} />
            Cite
          </label> : cited && <span className="sf-cite sf-cited"><Check size={14} aria-hidden="true" /> Cited</span>}
        </article>;
      })}
    </div>}
    {records.length > visibleCount && <div className="sw-more">
      <span>Showing {visibleCount} of {records.length}</span>
      <Button variant="secondary" onClick={() => setVisibleCount(visibleCount + evidencePageSize)}>Show more records</Button>
    </div>}
  </section>;
}

function statusTone(state: string) {
  switch (state) {
    case 'Approved':
    case 'Observed': return 'positive';
    case 'Returned':
    case 'Pending supervisor review':
    case 'Data unavailable': return 'attention';
    default: return 'neutral';
  }
}

export function ServerForensics({ nodeId }: { nodeId: string }) {
  const api = useApiClient();
  const [items, setItems] = useState<ServerInvestigation[]>([]);
  const [active, setActive] = useState<ServerInvestigation | null>(null);
  const [creating, setCreating] = useState(false);
  const [viewAll, setViewAll] = useState(false);
  const [title, setTitle] = useState('');
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [from, setFrom] = useState('');
  const [through, setThrough] = useState('');
  const [page, setPage] = useState(0);
  const [panel, setPanel] = useState('review');
  const [start, setStart] = useState(() => localInput(new Date(Date.now() - 24 * 60 * 60_000)));
  const [end, setEnd] = useState(() => localInput(new Date()));
  const [findings, setFindings] = useState('');
  const [assessment, setAssessment] = useState<InvestigationAssessment>(unknownAssessment);
  const [selected, setSelected] = useState<string[]>([]);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [exportCount, setExportCount] = useState(0);
  const [reportMode, setReportMode] = useState<ForensicReportMode>('soc');
  const [freshnessHours, setFreshnessHours] = useState(168);

  useEffect(() => {
    let cancelled = false;
    api.listServerInvestigations(nodeId).then((results) => {
      if (!cancelled) setItems((current) => current.length ? current : results);
    }).catch((err: unknown) => {
      if (!cancelled) setError(err instanceof Error ? err.message : 'Could not load investigations.');
    });
    return () => { cancelled = true; };
  }, [api, nodeId]);

  function load(item: ServerInvestigation) {
    setActive(item);
    setFindings(item.document.findings ?? '');
    setAssessment(item.document.assessment ?? unknownAssessment);
    setSelected(item.document.evidence_ids ?? []);
    setNote('');
  }

  async function run(work: () => Promise<void>) {
    setError('');
    setMessage('');
    setBusy(true);
    try {
      await work();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The investigation request failed.');
    } finally {
      setBusy(false);
    }
  }

  function saveItem(item: ServerInvestigation) {
    setItems((current) => [item, ...current.filter((entry) => entry.document.id !== item.document.id)]);
    load(item);
  }

  function update(action: InvestigationAction) {
    if (!active) return;
    void run(async () => {
      saveItem(await api.updateServerInvestigation(nodeId, active.document.id, {
        revision: active.revision, action, findings, evidence_ids: selected, note,
        ...((action === 'save' || action === 'submit') ? { assessment } : {}),
      }));
      setMessage(action === 'save' ? 'Findings saved.' : 'Investigation updated.');
    });
  }

  function download(withReceipt = false) {
    if (!active) return;
    void run(async () => {
      const { buildServerForensicsPDF } = await import('./report');
      const { readPreservedWindowsEvent } = await import('./windowsEvidence');
      const receipts = await api.listForensicArtifacts(nodeId, active.document.id).catch(() => []);
      const originals = await Promise.all(receipts.filter((item) => item.kind === 'windows_event_xml').map(async (receipt) => {
        try {
          const artifact = await api.downloadForensicArtifact(nodeId, active.document.id, receipt.id);
          return { receipt, verified: true, event: readPreservedWindowsEvent(await artifact.blob.text()) };
        } catch {
          return { receipt, verified: false };
        }
      }));
      const pdf = buildServerForensicsPDF(active, new Date(), { mode: reportMode, freshnessHours, originals });
      if (withReceipt) {
        await api.preserveForensicArtifact(nodeId, active.document.id, active.revision, 'pdf', pdf);
        setExportCount((count) => count + 1);
      }
      const url = URL.createObjectURL(pdf);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'control-one-server-forensics-' + active.document.id + '-' + reportMode + '.pdf';
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
      setMessage(withReceipt ? 'PDF exported and its custody receipt recorded.' : 'PDF exported.');
    });
  }

  const report = active?.document;
  const editable = report?.state === 'Draft' || report?.state === 'Returned';

  const returnToReview = () => setPanel('review');
  const query = search.trim().toLocaleLowerCase();
  const matches = items.filter(({ document: item }) => {
    const day = localInput(new Date(item.start)).slice(0, 10);
    return investigationTitle(item).toLocaleLowerCase().includes(query) &&
      (status ? item.state === status : item.state !== 'Trashed') && (!from || day >= from) && (!through || day <= through);
  });
  const filteredPage = Math.min(page, Math.max(0, Math.ceil(matches.length / investigationPageSize) - 1));
  const visibleItems = viewAll
    ? matches.slice(filteredPage * investigationPageSize, (filteredPage + 1) * investigationPageSize)
    : items.filter(({ document }) => document.state !== 'Trashed').slice(0, 3);

  function changeTrashState(item: ServerInvestigation, action: 'trash' | 'restore') {
    void run(async () => {
      const updated = await api.updateServerInvestigation(nodeId, item.document.id, {
        revision: item.revision, action, findings: '', evidence_ids: [], note: '',
      });
      setItems((current) => [updated, ...current.filter((entry) => entry.document.id !== item.document.id)]);
      if (report?.id === item.document.id) setActive(null);
      setMessage(action === 'trash' ? 'Draft moved to Trash. You can restore it from View all investigations.' : 'Draft restored.');
    });
  }

  return <section className="sw-workspace" aria-label="Server Forensics">
    <header className="sw-toolbar">
      <div className="sw-title">
        <span className="sw-mark"><ScanLine size={23} aria-hidden="true" /></span>
        <h2>{viewAll ? 'All investigations' : 'Server Forensics'}</h2>
      </div>
      <div className="sf-toolbar-actions">
        {viewAll && <Button variant="secondary" onClick={() => setViewAll(false)}>Back to Forensics</Button>}
        <Button variant="secondary" className="sf-new" disabled={busy} aria-expanded={creating} onClick={() => {
          setViewAll(false);
          setCreating(viewAll || !creating);
        }}>
          <Plus aria-hidden="true" /> New investigation
        </Button>
      </div>
    </header>
    {creating && !viewAll && <form className="sf-create" onSubmit={(event) => {
      event.preventDefault();
      if (!title.trim()) { setError('Enter an investigation title.'); return; }
      void run(async () => {
        saveItem(await api.createServerInvestigation(nodeId, new Date(start).toISOString(), new Date(end).toISOString(), title.trim()));
        returnToReview();
        setCreating(false);
        setTitle('');
      });
    }}>
      <label>Investigation title<input value={title} onChange={(event) => setTitle(event.target.value)} maxLength={120} required /></label>
      <label>Window start (local time)<input type="datetime-local" value={start} required onChange={(event) => setStart(event.target.value)} /></label>
      <label>Window end (local time)<input type="datetime-local" value={end} required onChange={(event) => setEnd(event.target.value)} /></label>
      <div className="sf-form-actions">
        <Button type="button" variant="ghost" onClick={() => setCreating(false)}>Cancel</Button>
        <Button type="submit" disabled={busy}>Create investigation</Button>
      </div>
    </form>}
    {error && <p role="alert" className="sf-feedback sf-error">{error}</p>}
    {message && <p role="status" className="sf-feedback">{message}</p>}
    <section className="sw-content sf-library" aria-label={viewAll ? 'Investigation results' : 'Recent investigations'}>
      {!viewAll && <header className="sw-section-heading">
        <h3>Recent investigations</h3>
        <Button variant="ghost" disabled={busy} onClick={() => { setCreating(false); setViewAll(true); }}>View all investigations</Button>
      </header>}
      {viewAll && <div className="sf-library-filters">
        <label className="sf-picker">Search by title<input type="search" value={search} onChange={(event) => { setSearch(event.target.value); setPage(0); }} /></label>
        <label className="sf-picker">Status<select value={status} onChange={(event) => { setStatus(event.target.value); setPage(0); }}>
          <option value="">Active and approved</option>
          {investigationStatuses.map((value) => <option key={value}>{value}</option>)}
          <option value="Trashed">Trash</option>
        </select></label>
        <label className="sf-picker">Start date from<input type="date" value={from} onChange={(event) => { setFrom(event.target.value); setPage(0); }} /></label>
        <label className="sf-picker">Start date through<input type="date" value={through} onChange={(event) => { setThrough(event.target.value); setPage(0); }} /></label>
      </div>}
      {visibleItems.length > 0 ? <ul className="sf-library-list">
        {visibleItems.map((entry) => {
          const item = entry.document;
          return <li key={item.id}>
          <button type="button" className="sf-library-row" disabled={busy || item.state === 'Trashed'} aria-current={report?.id === item.id ? 'true' : undefined}
            onClick={() => void run(async () => {
              if (report?.id !== item.id) load(await api.getServerInvestigation(nodeId, item.id));
              returnToReview();
              setCreating(false);
              setViewAll(false);
            })}>
            <span><strong>{investigationTitle(item)}</strong><small>{displayDate(item.start)}{item.title && ' · ' + item.id.slice(0, 8)}</small></span>
            <span className="sw-badge" data-tone={statusTone(item.state)}><span aria-hidden="true" />{item.state === 'Trashed' ? 'Trash' : item.state}</span>
          </button>
          {item.state === 'Draft' && <Button variant="ghost" size="icon" className="sf-library-trash" disabled={busy} title="Move draft to Trash"
            aria-label={'Move ' + investigationTitle(item) + ' to Trash'} onClick={() => changeTrashState(entry, 'trash')}>
            <Trash2 aria-hidden="true" />
          </Button>}
          {item.state === 'Trashed' && <Button variant="ghost" disabled={busy}
            aria-label={'Restore ' + investigationTitle(item)} onClick={() => changeTrashState(entry, 'restore')}>Restore</Button>}
        </li>;
        })}
      </ul> : <p className="sw-muted">{viewAll && items.length ? 'No investigations match these filters.' : 'No saved investigations.'}</p>}
      {viewAll && matches.length > investigationPageSize && <div className="sf-form-actions">
        <Button variant="secondary" disabled={filteredPage === 0} onClick={() => setPage(filteredPage - 1)}>Previous</Button>
        <span>{filteredPage + 1} of {Math.ceil(matches.length / investigationPageSize)}</span>
        <Button variant="secondary" disabled={(filteredPage + 1) * investigationPageSize >= matches.length} onClick={() => setPage(filteredPage + 1)}>Next</Button>
      </div>}
    </section>
    {!viewAll && !report && !creating && <div className="sw-empty">
      <span className="sw-mark"><FolderSearch size={24} aria-hidden="true" /></span>
      <h3>{items.length ? 'Open an investigation' : 'Investigate this server'}</h3>
      <p>{items.length ? 'Choose a saved investigation or start a new one.' : 'Choose a time range to capture the available evidence for this server.'}</p>
    </div>}
    {!viewAll && report && active && <>
      <section className="sw-brief" aria-label="Investigation summary">
        <div className="sw-brief-top">
          <div className="sw-brief-title">
            <div className="sw-brief-kicker">
              <Server size={15} aria-hidden="true" /> Investigation <span className="sf-reference">{report.id.slice(0, 8)}</span>
              <span className="sw-badge" data-tone={statusTone(report.state)}><span aria-hidden="true" />{report.state}</span>
            </div>
            <h3>{report.title || report.server}</h3>
            {report.title && <p>{report.server}</p>}
            <p>{report.os || 'OS undetermined'}</p>
          </div>
        </div>
        <div className="sf-report-controls" role="group" aria-label="Report settings and export">
          <div className="sf-report-settings">
            <label className="sf-picker">Report mode
              <select value={reportMode} onChange={(event) => setReportMode(event.target.value as ForensicReportMode)}>
                {Object.entries(forensicReportModes).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select>
            </label>
          </div>
          <div className="sw-action-buttons">
            <Button variant="ghost" size="icon" className="sw-refresh" disabled={busy} aria-label="Reload investigation" title="Reload investigation" onClick={() => void run(async () => saveItem(await api.getServerInvestigation(nodeId, report.id)))}>
              <RefreshCw aria-hidden="true" />
            </Button>
            <Button variant="secondary" className="sf-export" disabled={busy} onClick={() => download()}><Download aria-hidden="true" /> Export PDF</Button>
          </div>
        </div>
        <dl className="sw-scope">
          <div><dt>Investigation window</dt><dd><time dateTime={report.start}>{displayDate(report.start)}</time><span aria-hidden="true"> → </span><span className="sr-only"> to </span><time dateTime={report.end}>{displayDate(report.end)}</time></dd></div>
          <div><dt>Evidence captured</dt><dd><time dateTime={report.captured_at}>{displayDate(report.captured_at)}</time></dd></div>
          <div><dt>Revision</dt><dd>{active.revision}</dd></div>
        </dl>
      </section>

      <div className="sf-grid">
        <Tabs value={panel} onValueChange={setPanel} className="sw-main">
          <TabsList className="sw-tabs" aria-label="Investigation sections">
            <TabsTrigger value="review"><ClipboardCheck aria-hidden="true" /> Review</TabsTrigger>
            <TabsTrigger value="timeline"><Activity aria-hidden="true" /> Timeline</TabsTrigger>
            <TabsTrigger value="inventory"><Layers aria-hidden="true" /> Inventory</TabsTrigger>
            <TabsTrigger value="custody">Evidence custody</TabsTrigger>
          </TabsList>
          <TabsContent value="review" className="sw-pane">
            <section className="sw-content">
              <header className="sw-section-heading">
                <h3>Analyst findings</h3>
                {selected.length > 0 && <span>{selected.length} cited {selected.length === 1 ? 'record' : 'records'}</span>}
              </header>
              {editable ? <>
                <label className="sf-field"><span className="sr-only">Findings</span>
                  <textarea rows={4} value={findings} maxLength={12000} placeholder="Record what the evidence supports and what remains unknown." onChange={(event) => setFindings(event.target.value)} />
                </label>
                <div className="sf-footer">
                  <div className="sf-form-actions">
                    <Button variant="secondary" disabled={busy} onClick={() => update('save')}>Save findings</Button>
                    <Button disabled={busy} onClick={() => update('submit')}>Submit for supervisor review</Button>
                  </div>
                  <button type="button" className="sf-text-button" onClick={() => setPanel('timeline')}>Open timeline <ArrowUpRight size={15} aria-hidden="true" /></button>
                </div>
              </> : <p className="sf-findings">{report.findings || 'Undetermined'}</p>}
              <details className="mt-4 rounded-lg border border-border-subtle p-3" open={!editable}>
                <summary className="cursor-pointer text-sm font-semibold">Risk assessment</summary>
                {editable ? <div className="mt-3 space-y-3">
                  <div className="grid gap-3 sm:grid-cols-3">
                    <label className="sf-field">Disposition
                      <select className="w-full rounded border border-border-subtle bg-surface p-2" value={assessment.disposition} onChange={(event) => setAssessment({ ...assessment, disposition: event.target.value as InvestigationAssessment['disposition'] })}>
                        {['undetermined', 'benign', 'suspicious', 'confirmed_incident'].map((value) => <option key={value} value={value}>{assessmentLabel(value)}</option>)}
                      </select>
                    </label>
                    <label className="sf-field">Severity
                      <select className="w-full rounded border border-border-subtle bg-surface p-2" value={assessment.severity} onChange={(event) => setAssessment({ ...assessment, severity: event.target.value as InvestigationAssessment['severity'] })}>
                        {['undetermined', 'informational', 'low', 'medium', 'high', 'critical'].map((value) => <option key={value} value={value}>{assessmentLabel(value)}</option>)}
                      </select>
                    </label>
                    <label className="sf-field">Confidence
                      <select className="w-full rounded border border-border-subtle bg-surface p-2" value={assessment.confidence} onChange={(event) => setAssessment({ ...assessment, confidence: event.target.value as InvestigationAssessment['confidence'] })}>
                        {['undetermined', 'low', 'medium', 'high'].map((value) => <option key={value} value={value}>{assessmentLabel(value)}</option>)}
                      </select>
                    </label>
                  </div>
                  <label className="sf-field">Business impact<textarea rows={2} maxLength={2000} value={assessment.impact} onChange={(event) => setAssessment({ ...assessment, impact: event.target.value })} /></label>
                  <label className="sf-field">Next action<textarea rows={2} maxLength={2000} value={assessment.next_action} onChange={(event) => setAssessment({ ...assessment, next_action: event.target.value })} /></label>
                </div> : <dl className="mt-3 grid gap-2 text-sm">
                  <div><dt className="font-semibold">Disposition</dt><dd>{assessmentLabel(assessment.disposition)}</dd></div>
                  <div><dt className="font-semibold">Severity</dt><dd>{assessmentLabel(assessment.severity)}</dd></div>
                  <div><dt className="font-semibold">Confidence</dt><dd>{assessmentLabel(assessment.confidence)}</dd></div>
                  <div><dt className="font-semibold">Business impact</dt><dd className="sf-findings">{assessment.impact || 'Undetermined'}</dd></div>
                  <div><dt className="font-semibold">Next action</dt><dd className="sf-findings">{assessment.next_action || 'Unrecorded'}</dd></div>
                </dl>}
              </details>
            </section>
            {(report.state === 'Pending supervisor review' || !!report.reviews?.length) && <section className="sw-content sf-supervisor">
              <header className="sw-section-heading"><h3>Supervisor review</h3></header>
              {report.reviews?.map((review) => <div key={review.reviewed_revision} className="sf-review-entry">
                <span className="sw-badge" data-tone={review.action === 'approve' ? 'positive' : 'attention'}>{review.action === 'approve' ? 'Approved' : 'Returned'}</span>
                <p className="sw-muted"><time dateTime={review.at}>{displayDate(review.at)}</time> · Reviewed revision {review.reviewed_revision}</p>
                {review.note && <p className="sf-findings">{review.note}</p>}
              </div>)}
              {report.state === 'Pending supervisor review' && <>
                <label className="sf-field">Review note<textarea rows={3} value={note} maxLength={4000} onChange={(event) => setNote(event.target.value)} /></label>
                <div className="sf-form-actions">
                  <Button disabled={busy} onClick={() => update('approve')}>Approve investigation</Button>
                  <Button variant="secondary" disabled={busy} onClick={() => update('return')}>Return for investigation</Button>
                </div>
              </>}
            </section>}
          </TabsContent>
          <TabsContent value="timeline" className="sw-pane">
            <EvidenceList key={report.id} title="Historical event timeline" records={report.timeline} selected={selected} onChange={editable ? setSelected : undefined} />
          </TabsContent>
          <TabsContent value="inventory" className="sw-pane">
            <section className="sw-content sf-inventory-freshness" aria-label="Inventory freshness">
              <div>
                <h3>Inventory freshness</h3>
                {(() => {
                  const latest = report.inventory.map((entry) => entry.observed_at).filter((value) => Number.isFinite(Date.parse(value))).sort().at(-1);
                  const age = latest ? (Date.parse(report.captured_at) - Date.parse(latest)) / 3_600_000 : NaN;
                  return latest && Number.isFinite(age) && age >= 0
                    ? <p className="sw-muted">Latest observation <time dateTime={latest}>{displayDate(latest)}</time> · {Math.floor(age)} hours old at capture · <strong>{age > freshnessHours ? 'Stale' : 'Within threshold'}</strong></p>
                    : <p className="sw-muted">Freshness is undetermined for this snapshot.</p>;
                })()}
              </div>
              <label className="sf-picker">Freshness threshold
                <select value={freshnessHours} onChange={(event) => setFreshnessHours(Number(event.target.value))}>
                  <option value={24}>24 hours</option><option value={168}>7 days</option><option value={720}>30 days</option>
                </select>
              </label>
            </section>
            <EvidenceList key={report.id} title="Latest service inventory" records={report.inventory} selected={selected} onChange={editable ? setSelected : undefined} />
          </TabsContent>
          <TabsContent value="custody" className="sw-pane">
            <EvidenceCustody key={report.id} nodeId={nodeId} investigation={active} exportPDF={() => { if (!busy) download(true); }} exportCount={exportCount} />
          </TabsContent>
        </Tabs>

        <aside className="sf-coverage" aria-label="Evidence coverage">
          <header className="sw-section-heading">
            <h3><span className="sf-coverage-icon"><Radar size={17} aria-hidden="true" /></span> Evidence coverage</h3>
          </header>
          {report.coverage.some((entry) => entry.included != null) && <p className="sw-muted">Retention dates are within the investigation window for historical sources. Time between events does not establish an outage.</p>}
          <dl>
            {report.coverage.map((entry) => <div className="sf-coverage-row" key={entry.source}>
              <dt>{entry.source}</dt>
              <dd>
                <span className="sw-badge" data-tone={statusTone(entry.state)}><span aria-hidden="true" />{entry.state}</span>
                {entry.included != null && <p><strong>{entry.included.toLocaleString()}{entry.retained != null && ` of ${entry.retained.toLocaleString()}`}</strong> included in report</p>}
                {entry.earliest && entry.latest && <dl className="sf-retention-bounds">
                  <div><dt>Earliest retained</dt><dd><time dateTime={entry.earliest}>{new Date(entry.earliest).toLocaleString()}</time></dd></div>
                  <div><dt>Latest retained</dt><dd><time dateTime={entry.latest}>{new Date(entry.latest).toLocaleString()}</time></dd></div>
                </dl>}
                {entry.note && <p>{entry.note}</p>}
              </dd>
            </div>)}
          </dl>
          {report.coverage.some((entry) => entry.included != null) && <section className="sf-collector-gaps">
            <h4>Known collection gaps</h4>
            {report.last_agent_heartbeat && <p className="sw-muted">Last agent heartbeat at capture <time dateTime={report.last_agent_heartbeat}>{new Date(report.last_agent_heartbeat).toLocaleString()}</time>.</p>}
            {report.collector_gaps?.length ? <ul>{report.collector_gaps.map((gap) => <li key={gap.name}><strong>{gap.name}</strong> · {gap.state}{gap.backoff_reason && ` · ${gap.backoff_reason}`}</li>)}</ul>
              : <p className="sw-muted">{report.collector_state_available ? 'No disabled, stopped, or unsupported collectors were reported.' : 'Collector status was unavailable.'}</p>}
            <p className="sw-muted">These are the latest reported collector states. Start and end times of historical outages are unknown.</p>
          </section>}
        </aside>
      </div>
    </>}
  </section>;
}
