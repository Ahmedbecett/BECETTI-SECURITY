/**
 * Branding.
 *
 * A partner rebrands the console for their customers. The preview is the point
 * of this page: an administrator should see the actual colour pair and the
 * computed text colour before saving, not discover an unreadable header after.
 */
import { h, mount, clear, icon } from '../dom.js';
import { ICONS } from '../icons.js';
import { api } from '../api.js';
import { errorState, notifyError, notifyOk, skeletonRows, modal } from '../ui.js';

/** Relative luminance, used only for the page's own contrast preview. */
function luminance(hex) {
  const value = String(hex ?? '').replace('#', '');
  if (!/^[0-9a-fA-F]{6}$/.test(value)) return null;
  const channels = [0, 2, 4].map((i) => {
    const c = parseInt(value.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

/** Pick black or white text for a background — mirrors the server's rule. */
function readableOn(hex) {
  const l = luminance(hex);
  if (l === null) return '#FFFFFF';
  return l > 0.4 ? '#111111' : '#FFFFFF';
}

export async function render(container, ctx) {
  const formHost = h('div');
  const previewHost = h('div');

  const state = {
    brandName: '',
    primaryColor: '#0B7A75',
    accentColor: '#C9A227',
    supportEmail: '',
    legalFooter: '',
    source: 'platform',
  };

  // ---------------------------------------------------------------- preview --
  function drawPreview() {
    const bg = state.primaryColor;
    const onBg = readableOn(bg);
    const accent = state.accentColor;

    clear(previewHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Preview'),
        h('span.small.muted', null, `Resolved from: ${state.source}`)),
      h('div.card__body', null,
        h('div', {
          style: {
            borderRadius: '10px', overflow: 'hidden',
            border: '1px solid var(--border-subtle)',
          },
        },
          // Header bar — the colour a customer actually sees first.
          h('div', {
            style: {
              background: bg, color: onBg, padding: '16px 18px',
              display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px',
            },
          },
            h('div', { style: { display: 'flex', alignItems: 'center', gap: '10px' } },
              h('div', {
                style: {
                  width: '26px', height: '26px', borderRadius: '7px',
                  background: accent, display: 'flex',
                  alignItems: 'center', justifyContent: 'center',
                  color: readableOn(accent), fontWeight: '700', fontSize: '14px',
                },
              }, (state.brandName || 'B').slice(0, 1).toUpperCase()),
              h('strong', { style: { fontSize: '15px' } }, state.brandName || 'Untitled brand')),
            h('span', { style: { fontSize: '12px', opacity: '0.85' } }, 'Security console')),

          // Body — a report header and a call to action using the accent.
          h('div', { style: { padding: '18px', background: 'var(--bg-surface, #fff)' } },
            h('div', { style: { fontSize: '13px', fontWeight: '600', marginBottom: '4px' } },
              'Monthly security report'),
            h('div', { style: { fontSize: '12px', color: 'var(--text-muted, #666)', marginBottom: '14px' } },
              'Generated for this tenant with the branding above.'),
            h('div', { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
              h('span', {
                style: {
                  background: accent, color: readableOn(accent),
                  padding: '7px 13px', borderRadius: '6px',
                  fontSize: '12px', fontWeight: '600',
                },
              }, 'Open report'),
              h('span', { style: { fontSize: '11px', color: 'var(--text-muted, #666)' } },
                `Text on header: ${onBg}`)),
            state.legalFooter
              ? h('div', {
                style: {
                  marginTop: '16px', paddingTop: '10px', fontSize: '11px',
                  color: 'var(--text-muted, #666)', borderTop: '1px solid var(--border-subtle)',
                },
              }, state.legalFooter)
              : null,
            state.supportEmail
              ? h('div', { style: { marginTop: '6px', fontSize: '11px', color: 'var(--text-muted, #666)' } },
                `Support: ${state.supportEmail}`)
              : null)))));
  }

  // ------------------------------------------------------------------- form --
  async function load() {
    clear(formHost).appendChild(h('div.card', null, skeletonRows(4)));
    let data;
    try {
      data = await api.get('/branding');
    } catch (err) {
      clear(formHost).appendChild(h('div.card', null, errorState(err, load)));
      return;
    }
    Object.assign(state, data.branding ?? {});

    const name = h('input.input', { value: state.brandName, maxLength: 60 });
    const primary = h('input.input', { type: 'color', value: state.primaryColor });
    const accent = h('input.input', { type: 'color', value: state.accentColor });
    const email = h('input.input', { type: 'email', value: state.supportEmail ?? '', placeholder: 'soc@example.com' });
    const legal = h('input.input', { value: state.legalFooter ?? '', maxLength: 200, placeholder: 'Company name and registration, shown on reports' });

    // Live preview while choosing colours.
    primary.addEventListener('input', () => { state.primaryColor = primary.value; drawPreview(); });
    accent.addEventListener('input', () => { state.accentColor = accent.value; drawPreview(); });
    name.addEventListener('input', () => { state.brandName = name.value; drawPreview(); });
    email.addEventListener('input', () => { state.supportEmail = email.value; drawPreview(); });
    legal.addEventListener('input', () => { state.legalFooter = legal.value; drawPreview(); });

    const isCustom = state.source === 'tenant';

    clear(formHost).appendChild(h('div.card', null,
      h('div.card__header', null,
        h('h3', null, 'Your branding'),
        isCustom
          ? h('button.btn.btn--sm.btn--ghost', { type: 'button', onclick: reset }, 'Reset to platform default')
          : h('span.pill.pill--plain', null, 'Platform default')),
      h('div.card__body', null,
        h('div.stack', null,
          h('div.field', null,
            h('label', null, 'Brand name'),
            name,
            h('div.field__hint', null, 'Shown in the console header and on every report.')),
          h('div.row', null,
            h('div.field', null,
              h('label', null, 'Primary colour'),
              h('div.row', { style: { gap: '8px', alignItems: 'center' } },
                primary,
                h('code.small.mono', null, primary.value.toUpperCase()))),
            h('div.field', null,
              h('label', null, 'Accent colour'),
              h('div.row', { style: { gap: '8px', alignItems: 'center' } },
                accent,
                h('code.small.mono', null, accent.value.toUpperCase())))),
          h('div.field', null,
            h('label', null, 'Support email'),
            email),
          h('div.field', null,
            h('label', null, 'Legal footer'),
            legal),
          h('div.row', { style: { justifyContent: 'flex-end' } },
            h('button.btn.btn--primary', {
              type: 'button',
              onclick: async () => {
                try {
                  await api.put('/branding/tenant', {
                    brandName: name.value.trim(),
                    primaryColor: primary.value,
                    accentColor: accent.value,
                    supportEmail: email.value.trim(),
                    legalFooter: legal.value.trim(),
                  });
                  notifyOk('Branding saved', 'It applies to every page and report for this tenant.');
                  await load();
                } catch (err) {
                  notifyError('Could not save branding', err?.message ?? 'Check the brand name and colours.');
                }
              },
            }, 'Save branding'))))));

    drawPreview();
  }

  async function reset() {
    try {
      await api.del('/branding/tenant');
      notifyOk('Branding reset', 'The platform default is in use again.');
      await load();
    } catch (err) {
      notifyError('Could not reset branding', err?.message ?? 'The platform rejected the request.');
    }
  }

  // ------------------------------------------------------------------- paint --
  mount(container, h('div.stack', null,
    h('div.page__header', null,
      h('div', null,
        h('h2', null, 'Branding'),
        h('p.small.muted', null, 'Make the console and the reports look like yours. Colours are checked before they are stored.')),
      h('button.btn', { type: 'button', onclick: load }, icon(ICONS.refresh, 15), 'Refresh')),

    h('div.banner.banner--info', { role: 'note' },
      'Text colour on your header is computed for legibility, so a pale brand colour still produces a readable console.'),

    h('div.grid.grid--2', { style: { alignItems: 'start' } }, formHost, previewHost)));

  await load();
}
