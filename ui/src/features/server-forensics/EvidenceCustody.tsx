import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { useApiClient } from '@/hooks/useApiClient';
import type { ForensicArtifact, ServerInvestigation } from './types';

export function EvidenceCustody({ nodeId, investigation, exportPDF, exportCount }: {
  nodeId: string;
  investigation: ServerInvestigation;
  exportPDF: () => void;
  exportCount: number;
}) {
  const api = useApiClient();
  const report = investigation.document;
  const id = report.id;
  const [receipts, setReceipts] = useState<ForensicArtifact[]>([]);
  const [receiptID, setReceiptID] = useState('');
  const [eventID, setEventID] = useState('');
  const [xml, setXML] = useState<File>();
  const [candidate, setCandidate] = useState<File>();
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    api.listForensicArtifacts(nodeId, id).then((items) => {
      if (active) setReceipts(items);
    }).catch((e: unknown) => { if (active) setError(e instanceof Error ? e.message : 'Receipts are unavailable.'); });
    return () => { active = false; };
  }, [api, nodeId, id, exportCount]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError('');
    setStatus('');
    try { await action(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Evidence operation failed.'); }
    finally { setBusy(false); }
  }

  function preserve() {
    if (!xml || !eventID) return;
    void run(async () => {
      const receipt = await api.preserveForensicArtifact(nodeId, id, investigation.revision, 'windows_event_xml', xml, eventID);
      setReceipts((items) => [receipt, ...items]);
      setReceiptID(receipt.id);
      setStatus('Windows XML preserved and matched to retained event metadata.');
    });
  }

  function verify() {
    if (!receiptID || !candidate) return;
    void run(async () => {
      const receipt = await api.verifyForensicArtifact(nodeId, id, receiptID);
      const hash = await crypto.subtle.digest('SHA-256', await candidate.arrayBuffer());
      const digest = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
      if (receipt.sha256 !== digest || receipt.size !== candidate.size) {
        setError('Mismatch. This file differs from the preserved bytes.');
        return;
      }
      setStatus('Verified. This file and the stored copy match the SHA-256 receipt.');
    });
  }

  const selected = receipts.find((receipt) => receipt.id === receiptID);

  return <section className="sw-content space-y-5">
    <section className="space-y-3">
      <h3 className="font-semibold">Preserve a Windows event</h3>
      <p className="sw-muted">Choose a retained log and upload its Windows Event Viewer XML. Control One checks the channel, provider, computer and timestamp before preserving the exact file. The reported Windows record number comes from the XML.</p>
      <label className="sf-field">Retained log
        <select className="w-full rounded border border-border-subtle bg-surface p-2" value={eventID} onChange={(event) => setEventID(event.target.value)}>
          <option value="">Select a log</option>
          {report.timeline.filter((event) => event.source.startsWith('Telemetry log')).map((event) => <option value={event.id} key={event.id}>
            {event.id.slice(0, 8)} · {event.source} · {new Date(event.observed_at).toLocaleString()}
          </option>)}
        </select>
      </label>
      <label className="sf-field">Windows event XML<input type="file" accept=".xml" onChange={(event) => setXML(event.target.files?.[0])} /></label>
      <Button disabled={busy || !xml || !eventID} onClick={preserve}>Preserve original XML</Button>
    </section>
    <section className="space-y-3 border-t border-border-subtle pt-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-semibold">Custody receipts</h3>
        <Button variant="secondary" disabled={busy} onClick={exportPDF}>Export PDF with receipt</Button>
      </div>
      <p className="sw-muted">Receipts bind the stored bytes to the investigation revision and the signed-in actor. File verification compares bytes from the time of preservation.</p>
      {receipts.length > 0 && <>
        <label className="sf-field">Receipt
          <select className="w-full rounded border border-border-subtle bg-surface p-2" value={receiptID} onChange={(event) => { setReceiptID(event.target.value); setStatus(''); setError(''); }}>
            <option value="">Select a receipt</option>
            {receipts.map((receipt) => <option value={receipt.id} key={receipt.id}>{receipt.kind === 'pdf' ? 'PDF' : 'Windows XML'} · revision {receipt.revision} · {receipt.id.slice(0, 8)}</option>)}
          </select>
        </label>
        {selected && <div className="space-y-2 rounded border border-border-subtle p-3 text-sm">
          <p>Recorded {new Date(selected.captured_at).toLocaleString()} · {selected.size.toLocaleString()} bytes</p>
          <p className="break-all">Actor {selected.actor_id}</p>
          {selected.provenance.windows_record_id && <p>Windows record {selected.provenance.windows_record_id}</p>}
          <p className="break-all font-mono">SHA-256 {selected.sha256}</p>
          <Button variant="secondary" disabled={busy} onClick={() => void run(async () => {
            const file = await api.downloadForensicArtifact(nodeId, id, selected.id);
            const url = URL.createObjectURL(file.blob);
            const link = document.createElement('a');
            link.href = url; link.download = 'forensic-' + selected.id + (selected.kind === 'pdf' ? '.pdf' : '.xml'); link.click();
            window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
          })}>Download verified copy</Button>
        </div>}
        <label className="sf-field">File to verify<input type="file" onChange={(event) => {setCandidate(event.target.files?.[0]);setStatus('');setError('');}} /></label>
        <Button disabled={busy || !selected || !candidate} onClick={verify}>Verify file</Button>
      </>}
    </section>
    {status && <p role="status" className="sf-feedback">{status}</p>}
    {error && <p role="alert" className="sf-feedback sf-error">{error}</p>}
  </section>;
}
