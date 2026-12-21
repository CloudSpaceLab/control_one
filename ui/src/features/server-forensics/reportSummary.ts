import type { ServerInvestigation } from './types';

export function reportTime(value: string) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? new Intl.DateTimeFormat('en-GB', {
    timeZone: 'UTC', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
  }).format(date) + ' UTC' : 'Unavailable';
}

export function serverReportSummary(report: ServerInvestigation['document']) {
  const start = Date.parse(report.start), end = Date.parse(report.end);
  const duration = Number.isFinite(start) && Number.isFinite(end) && end >= start
    ? `${Math.floor((end - start) / 3600000)}h ${Math.floor(((end - start) % 3600000) / 60000)}m`
    : 'Unavailable';
  const dates = report.timeline.map(event => Date.parse(event.observed_at)).filter(Number.isFinite).sort((a, b) => a - b);
  const span = dates.length ? `${reportTime(new Date(dates[0]).toISOString())} to ${reportTime(new Date(dates[dates.length - 1]).toISOString())}` : 'No retained historical events in the selected period.';
  const sources = new Map<string, number>();
  for (const event of report.timeline) sources.set(event.source, (sources.get(event.source) ?? 0) + 1);
  const origins = report.timeline.flatMap((event, index) => event.origin ? [{ ...event.origin, ref: `E${index + 1}` }] : []);
  const countries = [...new Set(origins.map(origin => `${origin.country || origin.country_code} (${origin.country_code})`))];
  const estimates = origins.slice(0, 5).map(origin => `${origin.ref}: ${origin.ip}, ${origin.country || origin.country_code} (${origin.country_code}), ${origin.source} dataset ${origin.dataset_version}`).join('; ');
  const geography = countries.length ? `Estimated source-IP countries: ${countries.join(', ')}. ${origins.length} retained inbound records have source-IP country estimates. ${estimates}${origins.length > 5 ? '; additional estimates not shown' : ''}. IP geolocation does not establish a person's physical location. IP Geolocation by DB-IP: https://db-ip.com` : 'Originating countries unavailable: this investigation snapshot has no qualifying inbound source-IP country estimates.';
  return { duration, span, sources: [...sources.entries()].sort((a, b) => b[1] - a[1]), geography,
    continuity: 'The timeline shows retained observations; it does not establish continuous activity or complete collection.' };
}
