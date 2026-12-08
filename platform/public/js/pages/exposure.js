/**
 * Unified exposure (XDR).
 *
 * The screen exists to show one thing: a story. Not a feed of email alerts next
 * to a feed of endpoint alerts that an analyst has to join by hand at 02:00.
 *
 * Layout follows the story:
 *
 *   sources → correlate → the narrative (email, click, execution) → incident.
 *
 * A correlation always shows its pivot ("cfo@corp.ae") and its ordered steps,
 * so a reader can disagree with the grouping. An XDR product nobody can audit
 * trains its users to accept arbitrary groupings, which is worse than none.
 */
import { h, mount, clear, relTime, icon, num, fmtDateTime } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { emptyState, errorState, notifyError, notifyOk, skeletonRows, modal, statusPill } from '../ui.js';

const SOURCE_LABEL = {
  microsoft365: 'Microsoft 365',
  google_workspace: 'Google Workspace',
  linux_host: 'Linux server',
  aws_cloudtrail: 'AWS CloudTrail',
  okta: 'Okta',
  generic_webhook: 'Webhook',
};

const SOURCE_ICON = {
  microsoft365: 'building',
  google_workspace: 'building',
  linux_host: 'devices',
  aws_cloudtrail: 'activity',
  okta: 'lock',
  generic_webhook: 'wifi',
};

const KIND_LABEL = {
  phishing_to_execution: 'Phishing reached an endpoint',
  phishing_clicked: 'Phishing link opened',
  credential_attack: 'Sign-in attack',
  cloud_key_abuse: 'Cloud key misuse',
};

const SEVERITY_PILL = { critical: 'danger', high: 'danger', medium: 'warn', low: 'info', info: 'muted' };

export async function render(container, ctx) {
  const sourcesHost = h('div');
  const storyHost = h('div');
  const correlationsHost = h('div');

  // ------------------------------------------------------------------ sources --
  async function loadSources() {
    clear(sourcesHost).appendChild(h('div.card', null, skeletonRows(2)));
    let data;
    try {
      data = await api.get('/xdr/sources');
    } catch (err) {
      clear(sourcesHost).appendChild(h('div.card', null, errorState(err, loadSources)));
      return;
    }
    const sources = data.sources ?? [];

    const body = sources.length === 0
      ? emptyState({
        title: 'No sources connected',
        message: 'Connect Microsoft 365, Google Workspace or a Linux server to start correlating across them.',
        iconName: 'wifi',
      })
      : h('div.grid.grid--3', null, sources.map(sourceCard));

    clear(sourcesHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Connected sources'),
        h('div.row', null,
          h('button.btn.btn--sm', { type: 'button', onclick: openAddSource }, icon(ICONS.plus, 14), 'Connect source'),
          h('button.btn.btn--sm.btn--primary', { type: 'button', onclick: correlate }, icon(ICONS.refresh, 14), 'Correlate now'))),
      h('div.card__body', null, body)));
  }

  /** One connected-source tile. Extracted so the h() tree stays readable. */
  function sourceCard(source) {
    const meta = source.lastEventAt
      ? `${num(source.eventCount, 0)} event(s) · last ${relTime(source.lastEventAt)}`
      : 'No data received yet';

    return h('div.card.card--flat', { style: { padding: '14px' } },
      h('div.row', { style: { gap: '10px', alignItems: 'flex-start' } },
        icon(ICONS[SOURCE_ICON[source.kind] ?? 'wifi'], 18),
        h('div', { style: { minWidth: 0 } },
          h('div', null, h('strong', null, source.name)),
          h('div.small.muted', null, SOURCE_LABEL[source.kind] ?? source.kind),
          h('div.small.muted', { style: { marginTop: '6px' } }, meta))));
  }

  function openAddSource() {
    const kind = h('select.select', null,
      Object.entries(SOURCE_LABEL).map(([value, label]) => h('option', { value }, label)));
    const name = h('input.input', { placeholder: 'e.g. Contoso tenant' });

    modal({
      title: 'Connect a source',
      subtitle: 'The shared secret is shown once, at the end. Store it in the connector configuration.',
      render: (body) => {
        body.appendChild(h('div.stack', null,
          h('div.field', null, h('label', null, 'Source type'), kind),
          h('div.field', null, h('label', null, 'Display name'), name)));
      },
      footer: (footer) => {
        footer.appendChild(h('button.btn.btn--primary', {
          type: 'button',
          onclick: async () => {
            try {
              const created = await api.post('/xdr/sources', { kind: kind.value, name: name.value.trim() || SOURCE_LABEL[kind.value] });
              showSecret(created);
              await loadSources();
            } catch (err) {
              notifyError('Could not connect source', err?.message ?? 'The platform rejected the request.');
            }
          },
        }, 'Connect'));
      },
    });
  }

  function showSecret(source) {
    modal({
      title: 'Source connected',
      subtitle: 'This secret cannot be shown again.',
      render: (body) => {
        body.appendChild(h('div.stack', null,
          h('div.banner.banner--warn', null,
            'Copy this now. If it is lost, remove the source and connect it again.'),
          h('pre.mono', {
            style: {
              background: 'var(--surface-sunken, rgba(0,0,0,0.25))',
              padding: '12px',
              borderRadius: '8px',
              overflowX: 'auto',
              userSelect: 'all',
            },
          }, source.secret)));
      },
      footer: (footer) => {
        footer.appendChild(h('button.btn.btn--primary', {
          type: 'button',
          onclick: () => {
            navigator.clipboard?.writeText(source.secret).then(
              () => notifyOk('Copied', 'The secret is on your clipboard.'),
              () => notifyError('Copy failed', 'Select the text and copy it manually.'),
            );
          },
        }, 'Copy secret'));
      },
    });
  }

  async function correlate() {
    try {
      const result = await api.post('/xdr/correlate', { hours: 24 });
      const found = result.correlations ?? [];
      notifyOk(
        found.length > 0 ? 'Stories found' : 'Nothing new to join',
        found.length > 0
          ? `${found.length} cross-source narrative(s) built from ${result.examined} event(s).`
          : `${result.examined} event(s) examined; no new narrative.`,
      );
      await loadCorrelations();
    } catch (err) {
      notifyError('Could not correlate', err?.message ?? 'The platform rejected the request.');
    }
  }

  // ------------------------------------------------------------- correlations --
  async function loadCorrelations() {
    clear(correlationsHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/xdr/correlations');
    } catch (err) {
      clear(correlationsHost).appendChild(h('div.card', null, errorState(err, loadCorrelations)));
      return;
    }
    const items = data.correlations ?? [];

    clear(correlationsHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Stories'),
        h('span.small.muted', null, `${items.length} correlation(s)`)),
      items.length === 0
        ? emptyState({
          title: 'No stories yet',
          message: 'Connect a source, then press "Correlate now". A story appears when an email, a sign-in and an endpoint event share an account.',
          iconName: 'activity',
        })
        : h('div.stack', null, items.map(storyRow))));
  }

  /** One correlation, rendered as an ordered story with its pivot. */
  function storyRow(correlation) {
    const steps = Array.isArray(correlation.story) ? correlation.story : [];

    const header = h('div.row.row--between', { style: { alignItems: 'flex-start' } },
      h('div.row', { style: { gap: '10px', alignItems: 'flex-start' } },
        h(`span.pill.pill--${SEVERITY_PILL[correlation.severity] ?? 'muted'}`, null, correlation.severity ?? 'unknown'),
        h('div', null,
          h('div', null, h('strong', null, correlation.title)),
          h('div.small.muted', null,
            `${KIND_LABEL[correlation.kind] ?? correlation.kind} · pivot ${correlation.pivot ?? '—'} · ${relTime(correlation.createdAt)}`))),
      correlation.incidentId
        ? h('span.pill.pill--ok', null, 'In an incident')
        : h('button.btn.btn--sm', { type: 'button', onclick: () => promote(correlation) }, 'Open incident'));

    const timeline = h('ol', {
      style: { margin: '10px 0 0 0', paddingLeft: 0, listStyle: 'none' },
    }, steps.map((step) => h('li', {
      style: { position: 'relative', paddingLeft: '18px', marginBottom: '6px' },
    },
      h('span', {
        style: {
          position: 'absolute',
          left: 0,
          top: '6px',
          width: '8px',
          height: '8px',
          borderRadius: '50%',
          background: 'var(--status-info, #4a9eff)',
        },
      }),
      h('span.small.muted', { title: fmtDateTime(step.at) }, `${relTime(step.at)} · `),
      h('span', null, step.text))));

    return h('div', { style: { padding: '14px 0', borderBottom: '1px solid var(--border-subtle)' } },
      header,
      timeline);
  }

  async function promote(correlation) {
    try {
      const result = await api.post(`/xdr/correlations/${correlation.id}/promote`);
      notifyOk('Incident opened', `Incident #${result.number} — ${correlation.title}`);
      await loadCorrelations();
      ctx?.refreshChrome?.();
    } catch (err) {
      notifyError('Could not open incident', err?.message ?? 'The platform rejected the request.');
    }
  }

  // -------------------------------------------------------------------- paint --
  mount(container, h('div.stack', null,
    h('div.page__header', null,
      h('div', null,
        h('h2', null, 'Unified exposure (XDR)'),
        h('p.small.muted', null, 'One story from the email, the sign-in and the endpoint — not three alerts.')),
      h('div.row', null,
        h('button.btn', { type: 'button', onclick: () => Promise.all([loadSources(), loadCorrelations()]) },
          icon(ICONS.refresh, 15), 'Refresh'))),

    h('div.banner.banner--info', { role: 'note' },
      'Correlations are deterministic and explainable: each one shows the account or address that joined the events, in order. Unrelated events are deliberately left ungrouped.'),

    sourcesHost,
    storyHost,
    correlationsHost));

  await Promise.all([loadSources(), loadCorrelations()]);
}
