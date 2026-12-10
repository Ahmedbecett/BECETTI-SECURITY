/**
 * Compliance — the score an auditor will ask about.
 *
 * Nothing here is a checkbox someone ticked. Each control is evaluated by a
 * query against live platform data (see services/compliance-service.js), so a
 * score of 90% means "90% of the controls were provably true a moment ago".
 */
import { h, mount, clear, relTime, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { statusPill, emptyState, errorState, skeletonRows, meter } from '../ui.js';

export async function render(container, ctx) {
  const tabsHost = h('div.row');
  const bodyHost = h('div');

  mount(container, h('div.stack', null,
    h('div.banner.banner--info', null,
      icon(ICONS.compliance, 16),
      h('div', null,
        h('strong', null, 'Measured, not asserted.'),
        h('p.small', { style: { marginTop: '2px' } },
          'Every score below is computed from live platform data at the moment you open it. A control passes only when the underlying evidence proves it.'))),
    tabsHost,
    bodyHost));

  let frameworks = [];
  try {
    const data = await api.get('/compliance/frameworks');
    frameworks = data.frameworks ?? [];
  } catch (err) {
    bodyHost.appendChild(h('div.card', null, errorState(err, () => ctx.reload())));
    return;
  }

  if (frameworks.length === 0) {
    bodyHost.appendChild(h('div.card', null, emptyState({
      title: 'No compliance frameworks configured',
      message: 'This platform build exposes no framework definitions.',
      iconName: 'compliance',
    })));
    return;
  }

  let active = frameworks[0].name;

  function paintTabs() {
    clear(tabsHost).append(...frameworks.map((fw) => h('button.btn', {
      type: 'button',
      class: fw.name === active ? 'btn btn--primary' : 'btn',
      'aria-pressed': String(fw.name === active),
      onclick: () => { active = fw.name; paintTabs(); load(); },
    }, fw.name)));
  }

  async function load() {
    clear(bodyHost).appendChild(h('div.card', null, skeletonRows(4, 4)));
    let result;
    try {
      result = await api.get(`/compliance/${encodeURIComponent(active)}`);
    } catch (err) {
      clear(bodyHost).appendChild(h('div.card', null, errorState(err, load)));
      return;
    }
    clear(bodyHost).append(buildFrameworkView(result));
  }

  paintTabs();
  await load();
}

function buildFrameworkView(result) {
  const summary = result.summary ?? {};
  const score = result.score ?? 0;

  return h('div.stack', null,
    h('div.grid.grid--kpi', null,
      h('div.kpi', null,
        h('div.kpi__label', null, 'Compliance score'),
        h('div', { class: `kpi__value ${score >= 90 ? 'kpi__value--ok' : score >= 70 ? 'kpi__value--warn' : 'kpi__value--danger'}` },
          `${score}`, h('span', { style: { fontSize: '15px', color: 'var(--text-muted)' } }, '%')),
        h('div.kpi__sub', null, statusLabel(result.status))),
      h('div.kpi', null,
        h('div.kpi__label', null, 'Controls passing'),
        h('div.kpi__value', null, String(summary.passing ?? 0)),
        h('div.kpi__sub', null, `${summary.controls ?? 0} controls evaluated`)),
      h('div.kpi', null,
        h('div.kpi__label', null, 'Partial'),
        h('div', { class: `kpi__value ${(summary.partial ?? 0) > 0 ? 'kpi__value--warn' : ''}` }, String(summary.partial ?? 0)),
        h('div.kpi__sub', null, 'Some evidence, not all')),
      h('div.kpi', null,
        h('div.kpi__label', null, 'Failing'),
        h('div', { class: `kpi__value ${(summary.failing ?? 0) > 0 ? 'kpi__value--danger' : 'kpi__value--ok'}` }, String(summary.failing ?? 0)),
        h('div.kpi__sub', null, 'Needs remediation'))),

    h('div.card', null,
      h('div.card__header', null,
        h('h3', null, result.framework ?? 'Framework'),
        h('span.small.muted', null, `Evaluated ${relTime(result.evaluatedAt)}`)),
      h('div.card__body', null,
        h('div.row', { style: { justifyContent: 'space-between', marginBottom: '6px' } },
          h('span.small.secondary', null, 'Overall'),
          h('span.small.mono', null, `${score}%`)),
        meter(score))),

    h('div.card', null,
      h('div.card__header', null, h('h3', null, 'Controls')),
      h('div.table-wrap', null,
        h('table.table', null,
          h('thead', null, h('tr', null,
            h('th', null, 'Control'), h('th', null, 'Status'), h('th', null, 'Evidence'))),
          h('tbody', null, (result.controls ?? []).map((control) => h('tr', null,
            h('td', null,
              h('div.mono.small', null, control.id),
              h('div.small', { style: { fontWeight: '500', marginTop: '2px' } }, control.title)),
            h('td', null, controlPill(control.status)),
            h('td', null,
              h('div.stack', { style: { gap: '6px' } }, (control.evidence ?? []).map((e) => (
                h('div.row', { style: { gap: '8px', alignItems: 'flex-start' } },
                  h('span', { style: { color: e.passed ? 'var(--status-ok)' : 'var(--status-danger)', marginTop: '2px' } },
                    icon(e.passed ? ICONS.check : ICONS.close, 13)),
                  h('div', null,
                    h('div.small', null, e.title ?? e.check ?? 'Check'),
                    e.detail
                      ? h('div.small.muted.mono', null,
                        typeof e.detail === 'object'
                          ? Object.entries(e.detail).map(([k, v]) => `${k}=${v}`).join('  ')
                          : String(e.detail))
                      : null)))))))))))));
}

function controlPill(status) {
  if (status === 'pass') return h('span.pill.pill--ok', null, 'Passing');
  if (status === 'partial') return h('span.pill.pill--warn', null, 'Partial');
  return h('span.pill.pill--danger', null, 'Failing');
}

function statusLabel(status) {
  switch (status) {
    case 'compliant': return 'Compliant';
    case 'mostly_compliant': return 'Mostly compliant — close the remaining gaps';
    case 'partial': return 'Partial — material gaps remain';
    case 'gaps': return 'Significant gaps — remediation needed';
    default: return 'Score not available';
  }
}
