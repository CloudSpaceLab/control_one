import { jsPDF } from 'jspdf';

// jsPDF's built-in fonts use a limited encoding. Show unsupported characters
// explicitly instead of silently producing a different evidence string.
function printable(text: string): string {
  return text.replace(/[^\u0020-\u007E\u00A0-\u00FF\r\n\t]/gu, (character) => {
    const code = character.codePointAt(0)?.toString(16).toUpperCase();
    return '[U+' + code + ']';
  }).replaceAll('\t', '    ');
}

export function buildAlertForensicPDF(html: string): Blob {
  const source = new DOMParser().parseFromString(html, 'text/html');
  const report = new jsPDF({ unit: 'pt', format: 'a4', compress: true, putOnlyUsedFonts: true });
  const width = report.internal.pageSize.getWidth();
  const height = report.internal.pageSize.getHeight();
  const margin = 43;
  const bottom = height - 56;
  const title = printable(source.querySelector('h1')?.textContent ?? 'Alert forensic report');
  report.setProperties({ title, subject: 'Control One alert forensic report', author: 'Control One' });
  let y = 0;
  const evidencePages = new Map<string, number>();

  function pageHeader(cover: boolean) {
    const banner = cover ? 166 : 67;
    report.setFillColor('#101D2E');
    report.rect(0, 0, width, banner, 'F');
    report.setTextColor('#C1EDDD');
    report.setFont('helvetica', 'bold').setFontSize(10);
    report.text('CONTROL ONE  /  SECURITY OPERATIONS', margin, 34);
    report.setTextColor('#FFFFFF');
    if (cover) {
      report.setFont('times', 'normal').setFontSize(25);
      const lines: string[] = report.splitTextToSize(title, width - 2 * margin);
      report.text(lines.slice(0, 2), margin, 71, { lineHeightFactor: 1.12 });
    } else {
      report.setFont('helvetica', 'normal').setFontSize(10);
      report.text('Alert forensic report', margin, 52);
    }
    y = banner + 31;
  }

  function ensure(space: number) {
    if (y + space <= bottom) return;
    report.addPage();
    pageHeader(false);
  }

  function write(text: string, options: { size?: number; bold?: boolean; accent?: boolean; inset?: number } = {}) {
    const size = options.size ?? 10;
    const leading = size * 1.47;
    const x = margin + (options.inset ?? 0);
    const font = 'helvetica';
    const weight = options.bold ? 'bold' : 'normal';
    report.setFont(font, weight).setFontSize(size);
    const lines: string[] = report.splitTextToSize(printable(text), width - x - margin);
    for (const line of lines) {
      ensure(leading);
      report.setFont(font, weight).setFontSize(size);
      report.setTextColor(options.accent ? '#08675F' : '#182B3C');
      report.text(line, x, y);
      y += leading;
    }
  }

  pageHeader(true);
  const metrics = source.querySelector('header')?.dataset;
  const cardWidth = (width - 2 * margin - 20) / 3;
  const cards = [
    ['Alert occurrences', metrics?.occurrences], ['Retained events', metrics?.events],
    ['Evidence references', metrics?.references],
  ];
  cards.forEach(([label, value], index) => {
    const left = margin + index * (cardWidth + 10);
    report.setFillColor(index === 1 ? '#DDF1E8' : '#EFF3F3');
    report.roundedRect(left, 130, cardWidth, 57, 7, 7, 'F');
    report.setTextColor('#101D2E').setFont('helvetica', 'bold').setFontSize(17);
    report.text(printable(value ?? 'Unrecorded'), left + 12, 154);
    report.setFontSize(9);
    report.text(label ?? '', left + 12, 171);
  });
  y = 218;
  // The full title stays in the body even if the cover has to shorten it.
  write(title, { size: 13, bold: true });
  write(source.querySelector('header p:last-child')?.textContent ?? '');
  write('Characters outside the PDF font range appear as Unicode code points. HTML and JSON preserve the original text.');
  y += 8;

  for (const section of source.querySelectorAll('body > section')) {
    const heading = section.querySelector('h2')?.textContent ?? '';
    ensure(53);
    report.setDrawColor('#A3CABF');
    report.line(margin, y - 19, width - margin, y - 19);
    write(heading, { size: 16, bold: true, accent: true });
    let compactEvidence = false;
    for (const element of section.children) {
      switch (element.tagName) {
        case 'H3':
          compactEvidence = Boolean(element.id);
          ensure(compactEvidence ? 68 : 42);
          if (compactEvidence) {
            y += 5;
            evidencePages.set(element.id, report.getNumberOfPages());
            report.setFillColor('#E4F3EC');
            report.roundedRect(margin - 5, y - 13, width - 2 * margin + 10, 20, 4, 4, 'F');
            write(element.textContent ?? '', { bold: true, accent: true });
            y += 5;
          } else {
            write(element.textContent ?? '', { bold: true });
          }
          break;
        case 'DL': {
          const items = Array.from(element.children);
          if (compactEvidence) {
            const facts = new Map<string, string>();
            for (let index = 0; index + 1 < items.length; index += 2) {
              facts.set(items[index].textContent ?? '', items[index + 1].textContent ?? '');
            }
            const lines = [
              ['Time', 'Type', 'Source event type ID', 'HTTP status'],
              ['Message', 'Path'],
              ['Source channel', 'Control One event ID', 'Native source record ID', 'Request ID', 'Correlation ID', 'Source file'],
            ];
            for (const keys of lines) {
              const display = keys.filter((key) => facts.has(key)).map((key) => key + ': ' + facts.get(key)).join('  |  ');
              if (display) write(display, { size: 8.5 });
            }
          } else {
            for (let index = 0; index + 1 < items.length; index += 2) {
              const label = items[index].textContent ?? '';
              const value = items[index + 1].textContent ?? '';
              write(label + ': ' + value);
            }
          }
          break;
        }
        case 'OL':
          for (const item of Array.from(element.children)) {
            ensure(29);
            const date = item.querySelector('strong')?.textContent ?? '';
            const anchor = item.querySelector('a')?.getAttribute('href')?.slice(1);
            const body = (item.textContent ?? '').slice(date.length).trim();
            const markerY = y - 4;
            report.setFillColor('#08675F');
            report.circle(margin + 4, markerY, 2.8, 'F');
            const page = anchor && evidencePages.get(anchor);
            const linkY = y - 10;
            write(date + '  |  ' + body + (page ? ' [' + anchor + ']' : ''), { size: 9, inset: 17 });
            if (page) report.link(margin + 17, linkY, width - 2 * margin - 17, 15, { pageNumber: page });
            y += 2;
          }
          break;
        case 'UL':
          for (const item of Array.from(element.children)) {
            write('- ' + (item.textContent ?? ''));
          }
          break;
        case 'P':
          write(element.textContent ?? '');
          y += 5;
          break;
      }
    }
    y += 20;
  }

  write('Use the HTML evidence details or JSON export for the complete stored alert record.', { size: 9 });
  const total = report.getNumberOfPages();
  for (let page = 1; page <= total; page++) {
    report.setPage(page);
    report.setDrawColor('#D7E0DD');
    report.line(margin, height - 43, width - margin, height - 43);
    report.setTextColor('#476070').setFont('helvetica', 'normal').setFontSize(8);
    report.text('RESTRICTED SECURITY INFORMATION', margin, height - 26);
    report.text(page + ' / ' + total, width - margin, height - 26, { align: 'right' });
  }
  return report.output('blob');
}
