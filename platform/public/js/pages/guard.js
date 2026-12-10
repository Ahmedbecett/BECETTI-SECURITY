/**
 * AI & data guard.
 *
 * Two threats that no endpoint antivirus sees, because nothing is compromised:
 *
 *   1. An employee pastes a customer table or an API key into ChatGPT.
 *   2. A caller uses a cloned executive voice to authorise a transfer.
 *
 * Both are shown here together because both answer the same management
 * question — "is data leaving the company through channels we do not control?"
 * — and because an administrator should not have to know that two different
 * engines produce the answer.
 *
 * The page never shows a prompt. It shows a category, a severity and a
 * redacted excerpt, because storing prompts would make this console the
 * largest copy of the data it exists to protect.
 */
import { h, mount, clear, relTime, icon, num, fmtDateTime } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { emptyState, errorState, notifyError, notifyOk, skeletonRows } from '../ui.js';

const CATEGORY_LABEL = {
  credentials: 'Credentials',
  personal_data: 'Personal data',
  source_code: 'Source code',
  financial: 'Financial',
  trade_secret: 'Trade secret',
  patient_data: 'Patient data',
  classified: 'Classified',
};

const CATEGORY_ICON = {
  credentials: 'lock',
  personal_data: 'team',
  source_code: 'file',
  financial: 'reports',
  trade_secret: 'shieldAlert',
  patient_data: 'compliance',
  classified: 'alert',
};

const ACTION_PILL = { blocked: 'danger', warned: 'warn', allowed: 'muted' };
const VERDICT_PILL = { likely_synthetic: 'danger', uncertain: 'warn', likely_genuine: 'ok' };
const VERDICT_LABEL = {
  likely_synthetic: 'Likely synthetic',
  uncertain: 'Inconclusive',
  likely_genuine: 'Likely genuine',
};

/** Destination name from a hostname, for grouping in the summary. */
function destinationLabel(value) {
  if (!value) return 'Unknown destination';
  const known = {
    'chatgpt.com': 'ChatGPT',
    'chat.openai.com': 'ChatGPT',
    'claude.ai': 'Claude',
    'gemini.google.com': 'Gemini',
    'copilot.microsoft.com': 'Copilot',
    'perplexity.ai': 'Perplexity',
    'deepseek.com': 'DeepSeek',
  };
  return known[value] ?? value;
}

export async function render(container, ctx) {
  const summaryHost = h('div');
  const findingsHost = h('div');
  const deepfakeHost = h('div');
  const rulesHost = h('div');

  // ------------------------------------------------------------------ summary --
  async function loadSummary() {
    clear(summaryHost).appendChild(h('div.card', null, skeletonRows(3)));
    let summary;
    try {
      summary = await api.get('/ai-dlp/summary');
    } catch (err) {
      clear(summaryHost).appendChild(h('div.card', null, errorState(err, loadSummary)));
      return;
    }

    const total = summary.total ?? 0;
    const blocked = summary.blocked ?? 0;
    const byCategory = summary.byCategory ?? {};
    const destinations = summary.topDestinations ?? [];
    const topCategory = Object.entries(byCategory).sort((a, b) => b[1] - a[1])[0];

    clear(summaryHost).appendChild(h('div.grid.grid--kpi', null,
      h('div.kpi', null,
        h('div.kpi__label', null, 'Findings (all time)'),
        h('div.kpi__value', null, num(total, 0)),
        h('div.kpi__sub', null, topCategory
          ? `Most common: ${CATEGORY_LABEL[topCategory[0]] ?? topCategory[0]}`
          : 'No data left the fleet through AI tools')),
      h('div.kpi', null,
        h('div.kpi__label', null, 'Blocked before leaving'),
        h('div.kpi__value', { class: blocked > 0 ? 'kpi__value--ok' : undefined }, num(blocked, 0)),
        h('div.kpi__sub', null,
          total > 0 ? `${Math.round((blocked / total) * 100)}% of findings never reached the destination` : '—')),
      h('div.kpi', null,
        h('div.kpi__label', null, 'Busiest destination'),
        h('div.kpi__value', { style: { fontSize: '20px' } }, destinations[0] ? destinationLabel(destinations[0].destination) : '—'),
        h('div.kpi__sub', null, destinations[0] ? `${destinations[0].n} finding(s)` : 'Nothing recorded'))));
  }

  // ----------------------------------------------------------------- findings --
  async function loadFindings() {
    clear(findingsHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/ai-dlp/events', { limit: 50 });
    } catch (err) {
      clear(findingsHost).appendChild(h('div.card', null, errorState(err, loadFindings)));
      return;
    }
    const items = data.items ?? [];

    clear(findingsHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'What tried to leave'),
        h('span.small.muted', null, `${data.total ?? items.length} finding(s)`)),
      items.length === 0
        // "Nothing has left" is a claim about the world. What the data actually
        // supports is "nothing was observed", which is only reassuring if the
        // sensor has been watching. Say exactly that.
        ? emptyState({
          title: 'No DLP findings recorded',
          message: 'Nothing has been observed leaving the fleet through a monitored channel. '
            + 'This reflects only activity the sensor saw — an unmonitored browser, a personal device '
            + 'or a channel outside AI tooling would not appear here.',
          iconName: 'lock',
        })
        : h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'When'),
              h('th', null, 'Who'),
              h('th', null, 'Destination'),
              h('th', null, 'Data type'),
              h('th', null, 'Action'),
              h('th', null, 'Redacted excerpt'))),
            h('tbody', null, items.map((item) => h('tr', null,
              h('td.muted.small', { title: fmtDateTime(item.occurredAt) }, relTime(item.occurredAt)),
              h('td', null,
                h('div', null, item.userName ?? '—'),
                item.hostname ? h('div.small.muted.mono', null, item.hostname) : null),
              h('td', null, destinationLabel(item.destination)),
              h('td', null,
                h('div.row', { style: { gap: '6px' } },
                  icon(ICONS[CATEGORY_ICON[item.category] ?? 'file'], 14),
                  h('span.small', null, CATEGORY_LABEL[item.category] ?? item.category))),
              h('td', null, h(`span.pill.pill--${ACTION_PILL[item.actionTaken] ?? 'muted'}`, null,
                item.actionTaken ?? '—')),
              h('td.mono.small.truncate', { style: { maxWidth: '320px' }, title: item.excerpt ?? '' },
                item.excerpt ?? '—'))))))));
  }

  // ----------------------------------------------------------------- deepfake --
  async function loadDeepfake() {
    clear(deepfakeHost).appendChild(h('div.card', null, skeletonRows(3)));
    let data;
    try {
      data = await api.get('/deepfake/events', { limit: 25 });
    } catch (err) {
      clear(deepfakeHost).appendChild(h('div.card', null, errorState(err, loadDeepfake)));
      return;
    }
    const items = data.items ?? [];
    const synthetic = items.filter((i) => i.verdict === 'likely_synthetic').length;

    clear(deepfakeHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Voice and video calls'),
        h('span.small.muted', null, synthetic > 0 ? `${synthetic} call(s) flagged as synthetic` : 'No synthetic calls detected')),
      h('div.card__body', null,
        h('p.small.muted', { style: { marginTop: 0 } },
          'Analysis runs on the endpoint. Audio and video never leave the device — only a verdict and the features behind it are reported.'),
        items.length === 0
          ? emptyState({
            title: 'No calls analysed yet',
            message: 'Once the agent sees Zoom or Teams, verdicts appear here.',
            iconName: 'activity',
          })
          : h('div.table-wrap', null,
            h('table.table', null,
              h('thead', null, h('tr', null,
                h('th', null, 'When'), h('th', null, 'Application'), h('th', null, 'Type'),
                h('th', null, 'Verdict'), h('th', { class: 'num' }, 'Confidence'), h('th', null, 'Endpoint'))),
              h('tbody', null, items.map((item) => h('tr', null,
                h('td.muted.small', null, relTime(item.occurredAt)),
                h('td', null, item.application ?? '—'),
                h('td.small', null, item.mediaKind ?? '—'),
                h('td', null, h(`span.pill.pill--${VERDICT_PILL[item.verdict] ?? 'muted'}`, null,
                  VERDICT_LABEL[item.verdict] ?? item.verdict)),
                h('td.num', null, item.confidence != null ? `${Math.round(Number(item.confidence) * 100)}%` : '—'),
                h('td.mono.small', null, item.hostname ?? '—')))))))));
  }

  // -------------------------------------------------------------------- rules --
  async function loadRules() {
    clear(rulesHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/ai-dlp/rules');
    } catch (err) {
      clear(rulesHost).appendChild(h('div.card', null, errorState(err, loadRules)));
      return;
    }
    const rules = data.rules ?? [];
    const enabled = rules.filter((r) => r.enabled).length;

    clear(rulesHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Firewall rules'),
        h('span.small.muted', null, `${enabled} of ${rules.length} active`)),
      h('div.table-wrap', null,
        h('table.table', null,
          h('thead', null, h('tr', null,
            h('th', null, 'Rule'), h('th', null, 'Detects'), h('th', null, 'Severity'),
            h('th', null, 'Action'), h('th', null, 'State'), h('th', null, ''))),
          h('tbody', null, rules.map((rule) => h('tr', null,
            h('td', null,
              h('div', null, h('strong', null, rule.name)),
              rule.description ? h('div.small.muted.truncate', { style: { maxWidth: '380px' } }, rule.description) : null,
              rule.builtin ? null : h('span.pill.pill--plain', { style: { marginTop: '4px' } }, 'Custom')),
            h('td.small', null, CATEGORY_LABEL[rule.category] ?? rule.category),
            h('td.small', null, rule.severity),
            h('td', null, h(`span.pill.pill--${rule.action === 'block' ? 'danger' : 'warn'}`, null, rule.action)),
            h('td', null, h(`span.pill.pill--${rule.enabled ? 'ok' : 'muted'}`, null, rule.enabled ? 'On' : 'Off')),
            h('td', null,
              h('button.btn.btn--sm.btn--ghost', {
                type: 'button',
                onclick: () => toggleRule(rule),
              }, rule.enabled ? 'Disable' : 'Enable')))))))));
  }

  async function toggleRule(rule) {
    try {
      await api.patch(`/ai-dlp/rules/${rule.id}`, { enabled: !rule.enabled });
      notifyOk(rule.enabled ? 'Rule disabled' : 'Rule enabled', rule.name);
      await loadRules();
    } catch (err) {
      notifyError('Could not update rule', err?.message ?? 'The platform rejected the change.');
    }
  }

  // -------------------------------------------------------------------- paint --
  mount(container, h('div.stack', null,
    h('div.page__header', null,
      h('div', null,
        h('h2', null, 'AI & data guard'),
        h('p.small.muted', null, 'Data leaving through AI tools, and voices that are not who they claim to be.')),
      h('button.btn', {
        type: 'button',
        onclick: () => Promise.all([loadSummary(), loadFindings(), loadDeepfake(), loadRules()]),
      }, icon(ICONS.refresh, 15), 'Refresh')),

    h('div.banner.banner--info', { role: 'note' },
      'Rules run on the endpoint before a prompt is sent. This console stores categories and redacted excerpts — never the prompt itself.'),

    summaryHost,
    findingsHost,
    h('div.grid.grid--2', null, deepfakeHost, h('div')),
    rulesHost));

  await Promise.all([loadSummary(), loadFindings(), loadDeepfake(), loadRules()]);
}
