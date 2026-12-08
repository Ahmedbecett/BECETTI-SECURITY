/**
 * Reports — the artifact a customer pays for and forwards to an auditor.
 *
 * Generating one is a POST that renders HTML server-side; this page lists what
 * exists and opens a generated report in a new tab. The report is served from
 * an authenticated endpoint, so "open" fetches it with the bearer token and
 * opens a blob URL — a plain window.open would 401.
 */
import { h, mount, clear, relTime, fmtDate, fmtDateTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api, authHeaders } from '../api.js';
import { statusPill, emptyState, errorState, skeletonRows, modal, notifyOk, notifyError, notifyWarn } from '../ui.js';

// Mirrors KINDS in routes/reports.js exactly — the API validates the enum, so an
// option not in this list would be rejected on submit.
const KINDS = [
  { key: 'executive', label: 'Executive summary', help: 'Board-level: posture, incidents and what changed.' },
  { key: 'soc_summary', label: 'SOC summary', help: 'Operational: detection volume, response times, analyst load.' },
  { key: 'compliance', label: 'Compliance evidence', help: 'Control-by-control evidence for auditors.' },
  { key: 'incident', label: 'Incident report', help: 'What happened, what was done, what remains.' },
  { key: 'device_posture', label: 'Device posture', help: 'Every endpoint, its hardening score and protection state.' },
  { key: 'threat_landscape', label: 'Threat landscape', help: 'Which techniques and threat actors actually targeted this fleet.' },
];

export async function render(container, ctx) {
  const listHost = h('div');

  mount(container, h('div.stack', null,
    h('div.banner.banner--info', null,
      icon(ICONS.reports, 16),
      h('div', null,
        h('strong', null, 'Evidence you can hand over.'),
        h('p.small', { style: { marginTop: '2px' } },
          'Every report is generated from recorded data at the moment you ask for it — never a template with placeholder numbers.'))),
    h('div.row', null,
      h('div.flex-1'),
      h('button.btn', { type: 'button', onclick: () => load() }, icon(ICONS.refresh, 15), 'Refresh'),
      h('button.btn.btn--primary', {
        type: 'button', onclick: () => openGenerator(load),
      }, icon(ICONS.plus, 15), 'Generate report')),
    listHost));

  async function load() {
    clear(listHost).appendChild(h('div.card', null, skeletonRows(4, 4)));
    let data;
    try {
      data = await api.get('/reports');
    } catch (err) {
      clear(listHost).appendChild(h('div.card', null, errorState(err, load)));
      return;
    }

    const rows = data.items ?? data.reports ?? (Array.isArray(data) ? data : []);
    const card = h('div.card');
    if (rows.length === 0) {
      card.appendChild(emptyState({
        title: 'No reports generated yet',
        message: 'Generate an executive summary or a compliance evidence pack — both are ready in seconds.',
        iconName: 'reports',
        action: h('button.btn.btn--primary', { type: 'button', onclick: () => openGenerator(load) }, 'Generate the first report'),
      }));
      listHost.replaceChildren(card);
      return;
    }

    card.appendChild(h('div.table-wrap', null,
      h('table.table', null,
        h('thead', null, h('tr', null,
          h('th', null, 'Report'), h('th', null, 'Type'), h('th', null, 'Period'), h('th', null, 'Generated'), h('th'))),
        h('tbody', null, rows.map((row) => h('tr', null,
          h('td', null, h('div', { style: { fontWeight: '500' } }, row.title)),
          h('td.secondary.small', null, kindLabel(row.kind)),
          h('td.muted.small', null, `${fmtDate(row.periodStart)} → ${fmtDate(row.periodEnd)}`),
          h('td.muted.small', null, relTime(row.createdAt)),
          h('td', null, h('div.row', { style: { gap: '6px' } },
            h('button.btn.btn--sm', { type: 'button', onclick: () => openReport(row.id) }, 'Open'),
            h('button.btn.btn--sm', { type: 'button', onclick: () => openPdf(row.id) }, icon(ICONS.download, 14), 'PDF'),
            h('button.btn.btn--danger.btn--sm', {
              type: 'button',
              onclick: async () => {
                try {
                  await api.delete(`/reports/${row.id}`);
                  notifyOk('Report deleted', row.title);
                  await load();
                } catch (err) {
                  notifyError('Could not delete', err.message);
                }
              },
            }, 'Delete')))))))));

    listHost.replaceChildren(card);
  }

  await load();
}

function kindLabel(kind) {
  return KINDS.find((k) => k.key === kind)?.label ?? String(kind ?? '').replace(/_/g, ' ');
}

/** Fetch the rendered HTML with credentials, then open it as a blob. */
async function openReport(id) {
  try {
    const response = await fetch(`/api/v1/reports/${id}/html`, {
      headers: { accept: 'text/html', ...authHeaders() },
      credentials: 'include',
    });
    if (!response.ok) throw new Error(`The report could not be loaded (${response.status}).`);
    const html = await response.text();
    const blob = new Blob([html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const win = window.open(url, '_blank', 'noopener');
    if (!win) {
      notifyError('Pop-up blocked', 'Allow pop-ups for this console to open reports in a new tab.');
    }
    // Revoke after the new tab has had time to read it.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  } catch (err) {
    notifyError('Could not open the report', err.message);
  }
}

/**
 * Open the PDF rendering of a report.
 *
 * This is the file an auditor or insurer actually receives, so it is fetched
 * with the access token the same way the HTML view is, then handed to the
 * browser as a blob. A plain window.open() would drop the Authorization header
 * and the download would fail with 401.
 */
async function openPdf(id) {
  try {
    const response = await fetch(`/api/v1/branding/report/${id}.pdf`, {
      headers: { accept: 'application/pdf', ...authHeaders() },
      credentials: 'include',
    });
    if (!response.ok) throw new Error(`The PDF could not be generated (${response.status}).`);

    // The server says when it had to substitute characters, because it cannot
    // shape non-Latin scripts with standard PDF fonts. Better to warn the user
    // than to hand them a report with "?" where their brand name should be.
    if (response.headers.get('x-report-text-substituted') === '1') {
      notifyWarn('Some text could not be rendered',
        'The PDF uses standard fonts, so non-Latin characters were replaced. The HTML view preserves them.');
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const win = window.open(url, '_blank', 'noopener');
    if (!win) {
      notifyError('Pop-up blocked', 'Allow pop-ups for this console to open the PDF.');
    }
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  } catch (err) {
    notifyError('Could not open the PDF', err.message);
  }
}

async function openGenerator(reload) {
  const kind = h('select.select', null, KINDS.map((k) => h('option', { value: k.key }, k.label)));
  const help = h('p.small.muted', null, KINDS[0].help);
  kind.addEventListener('change', () => {
    help.textContent = KINDS.find((k) => k.key === kind.value)?.help ?? '';
  });

  const now = new Date();
  const defaultStart = new Date(now.getTime() - 30 * 86_400_000);
  const start = h('input.input', { type: 'date', value: defaultStart.toISOString().slice(0, 10) });
  const end = h('input.input', { type: 'date', value: now.toISOString().slice(0, 10) });
  const title = h('input.input', { type: 'text', placeholder: 'Optional title' });

  await modal({
    title: 'Generate a report',
    render: () => h('div.stack', null,
      h('div.field', null, h('label', null, 'Report type'), kind, help),
      h('div.row', { style: { gap: '16px' } },
        h('div.field.flex-1', null, h('label', null, 'From'), start),
        h('div.field.flex-1', null, h('label', null, 'To'), end)),
      h('div.field', null, h('label', null, 'Title (optional)'), title)),
    footer: (close) => [
      h('button.btn', { type: 'button', onclick: () => close() }, 'Cancel'),
      h('button.btn.btn--primary', {
        type: 'button',
        onclick: async (event) => {
          const startMs = new Date(start.value).getTime();
          const endMs = new Date(end.value).getTime();
          if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
            notifyError('Invalid period', 'The end date must be after the start date.');
            return;
          }
          event.currentTarget.disabled = true;
          try {
            const result = await api.post('/reports', {
              kind: kind.value,
              periodStart: new Date(startMs).toISOString(),
              periodEnd: new Date(endMs).toISOString(),
              ...(title.value.trim() ? { title: title.value.trim() } : {}),
            });
            notifyOk('Report generated', `${result.title ?? 'The report'} is ready.`);
            close();
            await reload();
          } catch (err) {
            notifyError('Could not generate the report', err.message);
            event.currentTarget.disabled = false;
          }
        },
      }, 'Generate'),
    ],
  });
}

export { openReport };
