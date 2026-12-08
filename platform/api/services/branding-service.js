/**
 * White-label branding for MSSPs.
 *
 * An MSSP reselling this platform under its own name cannot hand a customer a
 * report with our logo on it. But white-labelling is also the single easiest
 * place to accidentally let one tenant's identity leak into another's console,
 * so the resolution order is explicit and testable:
 *
 *   1. The tenant's own branding, if it has been re-branded directly.
 *   2. The branding of the partner that manages the tenant.
 *   3. The platform default.
 *
 * The lookup is always scoped by tenant id. There is no "look up branding by
 * partner" entry point that a request could reach with a partner id it guessed,
 * because that is how a customer would see a competitor's logo.
 */

/** Colours are validated as hex; they are interpolated into generated HTML. */
const HEX = /^#[0-9A-Fa-f]{6}$/;

export const PLATFORM_DEFAULT = Object.freeze({
  brandName: 'BECETTI SECURITY',
  primaryColor: '#C9A227',
  accentColor: '#0B7A75',
  logoUrl: null,
  supportEmail: null,
  supportUrl: null,
  legalFooter: null,
  hideVendorBrand: false,
  source: 'platform',
});

/** Reject anything that is not a 6-digit hex colour. */
export function validateColors({ primaryColor, accentColor }) {
  const problems = [];
  if (primaryColor != null && !HEX.test(primaryColor)) {
    problems.push(`primaryColor "${primaryColor}" is not a #RRGGBB colour`);
  }
  if (accentColor != null && !HEX.test(accentColor)) {
    problems.push(`accentColor "${accentColor}" is not a #RRGGBB colour`);
  }
  return { valid: problems.length === 0, problems };
}

/**
 * Choose black or white text for a background.
 *
 * Used for the report header and the console chrome. A partner that picks
 * yellow as its primary colour and gets white text on it produces an unreadable
 * report that looks like a defect rather than a brand.
 */
export function contrastText(hexColor) {
  if (!HEX.test(String(hexColor ?? ''))) return '#FFFFFF';
  const r = parseInt(hexColor.slice(1, 3), 16);
  const g = parseInt(hexColor.slice(3, 5), 16);
  const b = parseInt(hexColor.slice(5, 7), 16);
  // Relative luminance, sRGB, WCAG 2.x. Weights are the standard 0.2126 /
  // 0.7152 / 0.0722 — green dominates how bright a colour looks.
  const luminance = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
  return luminance > 0.6 ? '#111111' : '#FFFFFF';
}

/**
 * Resolve the branding a tenant's console and reports should use.
 *
 * @param {object} db
 * @param {string} tenantId
 * @returns {Promise<object>} branding, always with a `source`
 */
export async function resolveBranding(db, tenantId) {
  const own = await db.query(
    `select brand_name, primary_color, accent_color, logo_url, support_email,
            support_url, legal_footer, hide_vendor_brand
       from white_label_settings where tenant_id = $1`,
    [tenantId],
  );
  if (own.rows.length > 0) return toBranding(own.rows[0], 'tenant');

  // A tenant managed by a partner inherits that partner's branding.
  const viaPartner = await db.query(
    `select w.brand_name, w.primary_color, w.accent_color, w.logo_url, w.support_email,
            w.support_url, w.legal_footer, w.hide_vendor_brand
       from tenants t
       join white_label_settings w on w.partner_id = t.managed_by_partner_id
      where t.id = $1 and t.partner_access_enabled = true`,
    [tenantId],
  );
  if (viaPartner.rows.length > 0) return toBranding(viaPartner.rows[0], 'partner');

  return { ...PLATFORM_DEFAULT };
}

function toBranding(row, source) {
  return {
    brandName: row.brand_name,
    primaryColor: row.primary_color,
    accentColor: row.accent_color,
    logoUrl: row.logo_url,
    supportEmail: row.support_email,
    supportUrl: row.support_url,
    legalFooter: row.legal_footer,
    hideVendorBrand: row.hide_vendor_brand,
    source,
    // Precomputed so the report renderer cannot forget to call contrastText().
    onPrimaryText: contrastText(row.primary_color),
  };
}

/** Reject a brand name that is only whitespace or unreasonably long. */
export function validateBrandName(name) {
  const value = String(name ?? '').trim();
  if (value.length < 1) return { valid: false, reason: 'Brand name is required.' };
  if (value.length > 80) return { valid: false, reason: 'Brand name must be 80 characters or fewer.' };
  return { valid: true, value };
}
