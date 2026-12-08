/**
 * Exposure & red team.
 *
 * The product promise for this screen is one sentence: "we reached the
 * accounting server through this hole — click to close it." Every layout
 * decision here serves that sentence.
 *
 *   - The headline is a percentage of scenarios defended, not a list of alerts.
 *   - Each gap shows the path that was walked, step by step, so "we reached
 *     the accounting server" is evidence rather than a claim.
 *   - Every gap carries the control that closes it. A finding an administrator
 *     cannot act on is a finding they will learn to ignore.
 */
import { h, mount, clear, relTime, icon, num } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { emptyState, errorState, notifyError, notifyOk, skeletonRows, meter, statusPill } from '../ui.js';

const SEVERITY_PILL = {
  critical: 'danger',
  high: 'danger',
  medium: 'warn',
  low: 'info',
  info: 'muted',
};

export async function render(container, ctx) {
  const postureHost = h('div');
  const gapsHost = h('div');
  const catalogueHost = h('div');
  const historyHost = h('div');

  // ---------------------------------------------------------------- posture --
  async function loadPosture() {
    clear(postureHost).appendChild(h('div.card', null, skeletonRows(3)));
    let posture;
    try {
      posture = await api.get('/redteam/posture');
    } catch (err) {
      clear(postureHost).appendChild(h('div.card', null, errorState(err, loadPosture)));
      return;
    }

    const tested = posture.tested ?? 0;
    const pct = posture.protectedPct;

    // Nothing tested is not 100% protected. Saying "0 scenarios" is honest;
    // rendering a green 100% would be the single most misleading thing this
    // page could do.
    const headline = tested === 0
      ? 'Not tested yet'
      : `${pct}% of tested attack paths were stopped`;

    const card = h('div.card', null,
      h('div.card__body', null,
        h('div.row.row--between', null,
          h('div', null,
            h('h2', { style: { margin: '0 0 4px' } }, headline),
            h('p.small.muted', { style: { margin: 0 } },
              tested === 0
                ? 'Run a scenario below to find out what an attacker could actually reach.'
                : `${posture.defended} of ${tested} simulated attack path${tested === 1 ? ' was' : 's were'} stopped.`)),
          h('button.btn.btn--primary', { type: 'button', onclick: () => runAll() },
            icon(ICONS.bolt, 15), 'Run all scenarios')),
        tested > 0 ? h('div.mt-3', null, meter(pct, { max: 100 })) : null,
      ));

    clear(postureHost).appendChild(card);

    if (tested > 0 && (posture.gaps ?? []).length > 0) {
      clear(gapsHost).appendChild(h('div.card', null,
        h('div.card__header', null,
          h('h3', null, 'Open holes'),
          h('span.small.muted', null, `${posture.gaps.length} path(s) an attacker could still walk`)),
        h('div.card__body', null,
          h('div.stack', null, posture.gaps.map((gap) => h('div.row.row--between', {
            style: { padding: '10px 0', borderBottom: '1px solid var(--border-subtle)' },
          },
            h('div.row', null,
              h(`span.pill.pill--${SEVERITY_PILL[gap.severity] ?? 'muted'}`, null, gap.severity ?? 'unknown'),
              h('div', null,
                h('strong', null, labelFor(gap.scenario)),
                h('div.small.muted', null, `Last tested ${relTime(gap.lastTested)}`))),
            h('button.btn.btn--sm', { type: 'button', onclick: () => runScenario(gap.scenario) }, 'Re-test')))))));
    } else {
      clear(gapsHost);
    }
  }

  function labelFor(key) {
    return String(key ?? '').replace(/_/g, ' ').replace(/\b\w/g, (m) => m.toUpperCase());
  }

  // -------------------------------------------------------------- catalogue --
  async function loadCatalogue() {
    clear(catalogueHost).appendChild(h('div.card', null, skeletonRows(3)));
    let data;
    try {
      data = await api.get('/redteam/scenarios');
    } catch (err) {
      clear(catalogueHost).appendChild(h('div.card', null, errorState(err, loadCatalogue)));
      return;
    }
    const scenarios = data.scenarios ?? [];

    clear(catalogueHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Attack scenarios'),
        h('span.small.muted', null, 'Safe simulations against your real posture')),
      scenarios.length === 0
        ? emptyState({ title: 'No scenarios', message: 'No attack scenarios are available for this tenant.', iconName: 'bolt' })
        : h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'Scenario'),
              h('th', null, 'Technique'),
              h('th', null, 'Category'),
              h('th', null, 'Steps'),
              h('th', null, ''))),
            h('tbody', null, scenarios.map((sc) => h('tr', null,
              h('td', null,
                h('div', null, h('strong', null, sc.name)),
                sc.description ? h('div.small.muted.truncate', { style: { maxWidth: '420px' } }, sc.description) : null),
              h('td.mono.small', null, sc.technique ?? '—'),
              h('td.small', null, String(sc.category ?? '—').replace(/_/g, ' ')),
              h('td.num', null, Array.isArray(sc.steps) ? sc.steps.length : '—'),
              h('td', null, h('button.btn.btn--sm', { type: 'button', onclick: () => runScenario(sc.key) }, 'Run')))))))));
  }

  // ---------------------------------------------------------------- actions --
  async function runScenario(key) {
    const button = h('div');
    try {
      const result = await api.post('/redteam/runs', { scenarioKey: key });
      clear(button);
      showRun(result);
      notifyOk(
        result.attackSucceeded ? 'Hole found' : 'Attack stopped',
        result.attackSucceeded
          ? `${result.scenario}: the simulation reached its objective.`
          : `${result.scenario}: the simulation was blocked.`,
      );
      await Promise.all([loadPosture(), loadHistory()]);
    } catch (err) {
      notifyError('Could not run scenario', err?.message ?? 'The platform rejected the request.');
    }
  }

  async function runAll() {
    let catalogue;
    try {
      catalogue = await api.get('/redteam/scenarios');
    } catch (err) {
      notifyError('Could not load scenarios', err?.message ?? 'Unknown error');
      return;
    }
    const enabled = (catalogue.scenarios ?? []).filter((s) => s.enabled !== false);
    // Sequential on purpose: these run against live posture and a parallel
    // burst would look like an actual attack to the endpoint agents.
    for (const scenario of enabled) {
      try {
        await api.post('/redteam/runs', { scenarioKey: scenario.key });
      } catch {
        // One scenario failing must not abort the sweep.
      }
    }
    notifyOk('Sweep complete', `${enabled.length} scenario(s) re-tested.`);
    await Promise.all([loadPosture(), loadHistory()]);
  }

  /** Full detail of one run: the walked path and what would close it. */
  function showRun(run) {
    const path = Array.isArray(run.path) ? run.path : [];
    const findings = Array.isArray(run.findings) ? run.findings : [];

    const verdictBanner = h(
      `div.banner.banner--${run.attackSucceeded ? 'danger' : 'info'}`,
      { role: 'status' },
      run.attackSucceeded
        ? 'An attacker could complete this path today.'
        : 'This path was stopped by the configuration in place.',
    );

    const card = h('div.card', null,
      h('div.card__header', null,
        h('h3', null, run.scenario ?? 'Scenario result'),
        h('span.pill.pill--plain', null, run.severity ?? 'unknown')),
      h('div.card__body', null,
        h('div.stack', null,
          verdictBanner,
          run.summary ? h('p', null, run.summary) : null,

          path.length > 0 ? h('div', null,
            h('h4', { style: { margin: '12px 0 8px' } }, 'What the simulation did'),
            h('ol', { style: { margin: 0, paddingLeft: '20px' } },
              path.map((step) => h('li', { style: { marginBottom: '6px' } },
                h('span', null, step.description ?? step.op ?? 'step'),
                step.result ? h('span.small.muted', null, ` — ${step.result}`) : null)))) : null,

          findings.length > 0 ? h('div', null,
            h('h4', { style: { margin: '16px 0 8px' } }, 'How to close it'),
            h('div.stack', null, findings.map((f) => h('div.row', {
              style: { alignItems: 'flex-start', gap: '10px' },
            },
              icon(ICONS.check, 15),
              h('div', null,
                h('div', null, f.title ?? f.description ?? String(f)),
                f.remediation ? h('div.small.muted', null, f.remediation) : null))))) : null,

          findings.length === 0 && run.attackSucceeded
            ? h('p.small.warn-text', null, 'No specific remediation was identified for this path. Review the steps above with the endpoint policy that should have blocked them.')
            : null,

          h('div.row.mt-3', null,
            h('button.btn.btn--ghost', { type: 'button', onclick: () => { clear(actionHost); } }, 'Dismiss')))));

    const actionHost = h('div');
    clear(actionHost).appendChild(card);
    clear(gapsHost);
    gapsHost.appendChild(actionHost);

    if (ctx?.state) ctx.state.lastRun = run;
  }

  // ---------------------------------------------------------------- history --
  async function loadHistory() {
    clear(historyHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/redteam/runs', { limit: 20 });
    } catch (err) {
      clear(historyHost).appendChild(h('div.card', null, errorState(err, loadHistory)));
      return;
    }
    const runs = data.items ?? [];

    clear(historyHost).appendChild(h('div.card', null,
      h('div.card__header', null, h('h3', null, 'Recent runs')),
      runs.length === 0
        ? emptyState({ title: 'No runs yet', message: 'Run a scenario to establish a baseline.', iconName: 'clock' })
        : h('div.table-wrap', null,
          h('table.table', null,
            h('thead', null, h('tr', null,
              h('th', null, 'When'), h('th', null, 'Scenario'), h('th', null, 'Outcome'),
              h('th', null, 'Severity'), h('th', { class: 'num' }, 'Detections'))),
            h('tbody', null, runs.map((r) => h('tr', null,
              h('td.muted.small', null, relTime(r.startedAt)),
              h('td.mono.small', null, String(r.scenarioKey ?? '—').replace(/_/g, ' ')),
              h('td', null, h(`span.pill.pill--${r.attackSucceeded ? 'danger' : 'ok'}`, null,
                r.attackSucceeded ? 'Reached objective' : 'Blocked')),
              h('td.small', null, r.severity ?? '—'),
              h('td.num', null, num(r.detectionsFired, 0)))))))));
  }

  // ------------------------------------------------------------------ paint --
  mount(container, h('div.stack', null,
    h('div.page__header', null,
      h('div', null,
        h('h2', null, 'Exposure & red team'),
        h('p.small.muted', null, 'Safe simulations of real attack techniques, run against your live configuration.')),
      h('button.btn', { type: 'button', onclick: () => Promise.all([loadPosture(), loadCatalogue(), loadHistory()]) },
        icon(ICONS.refresh, 15), 'Refresh')),

    h('div.banner.banner--info', { role: 'note' },
      'These are simulations, not exploits. Every step is a read-only posture check against your own configuration — no credential is dumped and no file is encrypted.'),

    postureHost,
    gapsHost,
    catalogueHost,
    historyHost));

  await Promise.all([loadPosture(), loadCatalogue(), loadHistory()]);
}
