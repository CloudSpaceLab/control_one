import { describe, expect, it } from 'vitest';
import { inflateSync } from 'node:zlib';
import { buildAlertForensicPDF } from './alertForensicPdf';

function readBlob(blob: Blob): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(new Uint8Array(reader.result as ArrayBuffer));
    reader.onerror = () => reject(reader.error);
    reader.readAsArrayBuffer(blob);
  });
}

function objects(bytes: Uint8Array): Map<number, string> {
  const latin = Array.from(bytes, byte => String.fromCharCode(byte)).join('');
  return new Map(Array.from(latin.matchAll(/(\d+) 0 obj\s*([\s\S]*?)\s*endobj/g),
    match => [Number(match[1]), match[2]]));
}

function content(object: string): string {
  const stream = object.match(/stream\r?\n([\s\S]*?)\r?\nendstream/);
  if (!stream) return '';
  const bytes = Uint8Array.from(stream[1], char => char.charCodeAt(0));
  return inflateSync(bytes).toString('latin1');
}

describe('alert forensic PDF', () => {
  it('retains duplicate evidence rows without rendering the removed AI section', async () => {
    const html = `<body><header data-occurrences="3" data-events="2" data-references="1"><h1>Example</h1></header>
      <section><h2>Alert Overview and Detection</h2><dl><dt>Severity</dt><dd>high</dd></dl></section>
      <section><h2>Evidence Collection and Coverage</h2>
        <h3 id="E1">E1</h3><dl><dt>Time</dt><dd>1 Jan 2026, 12:00</dd><dt>Message</dt><dd>Same event</dd><dt>Control One event ID</dt><dd>same-id</dd></dl>
        <h3 id="E2">E2</h3><dl><dt>Time</dt><dd>1 Jan 2026, 12:00</dd><dt>Message</dt><dd>Same event</dd><dt>Control One event ID</dt><dd>same-id</dd></dl>
        <h3 id="R1">R1</h3><dl><dt>Type</dt><dd>web.request</dd><dt>Request ID</dt><dd>request-1</dd></dl>
      </section>
      <section><h2>AI Review and Analyst Findings</h2><p>Citations: E1, E2, R1</p></section></body>`;
    const pdfObjects = objects(await readBlob(buildAlertForensicPDF(html)));
    const pages = Array.from(pdfObjects.entries()).filter(([, object]) => /\/Type\s*\/Page\b/.test(object));
    const contents = pages.map(([, object]) => {
      const id = Number(object.match(/\/Contents\s+(\d+)/)?.[1]);
      return content(pdfObjects.get(id) ?? '');
    });
    const all = contents.join('\n');
    expect(all.match(/\(E1\s+\|/g)).toHaveLength(1);
    expect(all.match(/\(E2\s+\|/g)).toHaveLength(1);
    expect(all.match(/\(R1\s+\|/g)).toHaveLength(1);
    expect(all.match(/same-id/g)).toHaveLength(2);
    expect(all).toContain('request-1');
    expect(all).not.toContain('AI review and analyst findings');
    expect(all).not.toContain('Citations: E1, E2, R1');
  });

  it('shows the current node summary and labels absent details', async () => {
    const html = '<body><header><h1>Alert</h1></header></body>';
    const node = { id: 'node-1', tenant_id: 'tenant', hostname: 'Cloudspace', os: 'Windows 11', arch: 'amd64', state: 'active', agent_version: '1.2', created_at: '', updated_at: '' };
    const pdfObjects = objects(await readBlob(buildAlertForensicPDF(html, node)));
    const all = Array.from(pdfObjects.values()).filter(object => /\/Type\s*\/Page\b/.test(object))
      .map(object => content(pdfObjects.get(Number(object.match(/\/Contents\s+(\d+)/)?.[1])) ?? '')).join('\n');
    expect(all).toContain('Node summary');
    expect(all).toContain('Cloudspace');
    expect(all).toContain('Windows 11');
    expect(all).toContain('Unavailable');
    expect(all).toContain('Current node details at export time');
  });

  it('labels missing evidence and displays available source IP for an IP alert', async () => {
    const html = `<body><header data-occurrences="1" data-events="0" data-references="0"><h1>IP alert</h1></header>
      <section><h2>Investigation Summary</h2><dl><dt>Source IP</dt><dd>192.0.2.5</dd></dl></section>
      <section><h2>Evidence Collection and Coverage</h2><p>No evidence was retained.</p></section>
      <section><h2>AI Review and Analyst Findings</h2><p>No AI draft included.</p></section></body>`;
    const pdfObjects = objects(await readBlob(buildAlertForensicPDF(html)));
    const pageObjects = Array.from(pdfObjects.values()).filter(object => /\/Type\s*\/Page\b/.test(object));
    const all = pageObjects.map(object => content(pdfObjects.get(Number(object.match(/\/Contents\s+(\d+)/)?.[1])) ?? '')).join('\n');
    expect(all).toContain('192.0.2.5');
    expect(all).toContain('not applicable');
    expect(all).toContain('No evidence was retained.');
  });
});
