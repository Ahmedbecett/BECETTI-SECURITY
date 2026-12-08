/**
 * Minimal, dependency-free PDF writer.
 *
 * Reports are HTML today. An auditor, an insurer and a customer's procurement
 * team all want a PDF: a file that cannot silently change, opens the same on
 * every machine, and can be attached to a contract.
 *
 * Why not a library: every PDF library in the Node ecosystem either drags in a
 * headless browser or a large font stack. This module produces a correct
 * PDF 1.4 document from plain text with the standard Type1 fonts that every
 * reader already has. It is deliberately small and deliberately limited: it
 * renders structured text, not arbitrary layout.
 *
 * What it does: pagination, headings, paragraphs, key/value tables, horizontal
 * rules, page numbers, and a title. What it does not do: images, embedded
 * fonts, or right-to-left glyph shaping (see the note on Arabic below).
 *
 * ## The Arabic limitation, stated plainly
 *
 * The standard PDF fonts are not Unicode and cannot shape Arabic. Reports must
 * therefore be generated with Latin text, and the console labels them in the
 * language of the reader. Rendering Arabic correctly would require embedding a
 * TrueType font and performing bidi reordering; that is a real project and this
 * module does not pretend to have done it. Text that contains non-Latin
 * characters is transliterated away to '?' rather than dumped as broken glyphs,
 * and `containsUnsuitableText()` lets the caller warn instead of shipping a
 * corrupted report.
 */

const PAGE = Object.freeze({ width: 595, height: 842 }); // A4 at 72 dpi
const MARGIN = Object.freeze({ left: 56, right: 56, top: 64, bottom: 56 });

/** Latin-1 safe text: the standard fonts cannot render anything else. */
export function sanitiseText(value) {
  return String(value ?? '')
    // Normalise whitespace so a newline inside a cell cannot break the layout.
    .replace(/\r\n?/g, '\n')
    .replace(/\t/g, '    ')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/\u2026/g, '...')
    .split('')
    // Printable Latin-1 plus newline. Anything else becomes '?'.
    .map((ch) => {
      const code = ch.codePointAt(0);
      if (ch === '\n') return ch;
      if (code >= 32 && code <= 126) return ch;
      if (code >= 160 && code <= 255) return ch;
      return '?';
    })
    .join('');
}

/** True when a report would lose meaning because the text is not Latin. */
export function containsUnsuitableText(value) {
  return /[\u0600-\u06FF\u0590-\u05FF\u4E00-\u9FFF\u0E00-\u0E7F]/.test(String(value ?? ''));
}

/**
 * Escape a string for a PDF literal string.
 * Backslash, parentheses and CR are the only characters that can terminate or
 * corrupt a string in PDF syntax.
 */
function pdfString(value) {
  return sanitiseText(value)
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    // A literal newline is not allowed inside a PDF string; the renderer is
    // called with one line at a time so this should never fire, but a stray one
    // must not produce an unparseable file.
    .replace(/\n/g, ' ');
}

/**
 * Estimate the width of a line in points.
 *
 * Helvetica at 11pt averages a little under 0.5em per character for English
 * prose. This is an estimate, not a measurement: the consequence of being 5%
 * wrong is a slightly early line break, never overlapping text. Being wrong the
 * other way would clip content past the margin, so the estimate leans wide.
 */
export function estimateWidth(text, fontSize) {
  const t = String(text ?? '');
  // Characters that are reliably wider than average.
  const wide = (t.match(/[MW@%]/g) ?? []).length;
  const narrow = (t.match(/[iljtfr.,:;'|! ]/g) ?? []).length;
  const average = t.length - wide - narrow;
  const em = (average * 0.5) + (wide * 0.82) + (narrow * 0.28);
  return em * (fontSize / 1000) * 1000;
}

/** Greedy wrap to a maximum width. Never splits a word unless it must. */
export function wrapText(text, fontSize, maxWidth) {
  const lines = [];
  for (const paragraph of String(text ?? '').split('\n')) {
    if (paragraph.trim() === '') { lines.push(''); continue; }
    let current = '';
    for (const word of paragraph.split(/\s+/)) {
      const candidate = current ? `${current} ${word}` : word;
      if (estimateWidth(candidate, fontSize) <= maxWidth || current === '') {
        current = candidate;
      } else {
        lines.push(current);
        current = word;
      }
      // A single word longer than the line has to be broken somewhere.
      while (estimateWidth(current, fontSize) > maxWidth && current.length > 1) {
        let cut = current.length;
        while (cut > 1 && estimateWidth(current.slice(0, cut), fontSize) > maxWidth) cut -= 1;
        lines.push(current.slice(0, cut));
        current = current.slice(cut);
      }
    }
    if (current) lines.push(current);
  }
  return lines;
}

const CONTENT_WIDTH = PAGE.width - MARGIN.left - MARGIN.right;

/**
 * Lay blocks out into pages.
 *
 * Blocks: {type:'title'|'subtitle'|'heading'|'text'|'kv'|'rule'|'spacer'|'badge'}
 * Each block knows its height, which is what makes page breaking possible
 * before anything is drawn.
 */
function layout(blocks) {
  const pages = [];
  let ops = [];
  let cursor = PAGE.height - MARGIN.top;
  let pageNumber = 1;

  const newPage = () => {
    pages.push({ ops, pageNumber });
    ops = [];
    pageNumber += 1;
    cursor = PAGE.height - MARGIN.top;
  };

  const ensure = (needed) => {
    if (cursor - needed < MARGIN.bottom) newPage();
  };

  const drawText = (x, y, text, { size = 10, font = 'F1', color = '0 0 0' } = {}) => {
    ops.push(`BT /${font} ${size} Tf ${color} rg ${x} ${y} Td (${pdfString(text)}) Tj ET`);
  };

  for (const block of blocks) {
    switch (block.type) {
      case 'title': {
        const lines = wrapText(block.text, 22, CONTENT_WIDTH);
        ensure(lines.length * 26 + 12);
        for (const line of lines) {
          cursor -= 26;
          drawText(MARGIN.left, cursor, line, { size: 22, font: 'F2' });
        }
        cursor -= 8;
        break;
      }
      case 'subtitle': {
        const lines = wrapText(block.text, 11, CONTENT_WIDTH);
        ensure(lines.length * 15);
        for (const line of lines) {
          cursor -= 15;
          drawText(MARGIN.left, cursor, line, { size: 11, color: '0.28 0.30 0.33' });
        }
        cursor -= 6;
        break;
      }
      case 'heading': {
        const lines = wrapText(block.text, 13, CONTENT_WIDTH);
        ensure(lines.length * 19 + 10);
        cursor -= 10;
        for (const line of lines) {
          cursor -= 19;
          drawText(MARGIN.left, cursor, line, { size: 13, font: 'F2' });
        }
        cursor -= 4;
        break;
      }
      case 'text': {
        const lines = wrapText(block.text, 10, CONTENT_WIDTH);
        for (const line of lines) {
          ensure(14);
          cursor -= 14;
          drawText(MARGIN.left, cursor, line, { size: 10 });
        }
        cursor -= 4;
        break;
      }
      case 'kv': {
        // Two columns: label at the left margin, value at 42% across. The value
        // wraps within its own column rather than running off the page.
        const labelWidth = CONTENT_WIDTH * 0.40;
        const valueX = MARGIN.left + labelWidth + 8;
        const valueWidth = CONTENT_WIDTH - labelWidth - 8;
        const labelLines = wrapText(block.label, 10, labelWidth);
        const valueLines = wrapText(block.value, 10, valueWidth);
        const rows = Math.max(labelLines.length, valueLines.length);
        ensure(rows * 14 + 4);
        for (let i = 0; i < rows; i += 1) {
          cursor -= 14;
          if (labelLines[i]) drawText(MARGIN.left, cursor, labelLines[i], { size: 10, color: '0.28 0.30 0.33' });
          if (valueLines[i]) drawText(valueX, cursor, valueLines[i], { size: 10, font: 'F2' });
        }
        cursor -= 2;
        break;
      }
      case 'rule': {
        ensure(12);
        cursor -= 6;
        ops.push(`0.85 0.87 0.89 RG 0.8 w ${MARGIN.left} ${cursor} m ${PAGE.width - MARGIN.right} ${cursor} l S`);
        cursor -= 6;
        break;
      }
      case 'spacer': {
        cursor -= Math.min(block.height ?? 10, PAGE.height - MARGIN.top - MARGIN.bottom);
        break;
      }
      case 'badge': {
        // A filled box with text: used for the overall posture verdict, which
        // should be the first thing a reader sees after the title.
        const [r, g, b] = block.rgb ?? [0.79, 0.63, 0.15];
        const label = String(block.text ?? '');
        ensure(30);
        cursor -= 24;
        ops.push(`${r} ${g} ${b} rg ${MARGIN.left} ${cursor - 6} ${CONTENT_WIDTH} 24 re f`);
        const textColour = (r * 0.2126 + g * 0.7152 + b * 0.0722) > 0.6 ? '0.07 0.07 0.07' : '1 1 1';
        drawText(MARGIN.left + 10, cursor + 1, label, { size: 12, font: 'F2', color: textColour });
        cursor -= 10;
        break;
      }
      default:
        break;
    }
  }

  pages.push({ ops, pageNumber });
  return pages;
}

/** Parse '#RRGGBB' to PDF rgb components. */
export function hexToRgb(hex) {
  if (!/^#[0-9A-Fa-f]{6}$/.test(String(hex ?? ''))) return [0.12, 0.13, 0.15];
  const n = parseInt(hex.slice(1), 16);
  return [((n >> 16) & 255) / 255, ((n >> 8) & 255) / 255, (n & 255) / 255];
}

/**
 * Render a report to a PDF byte buffer.
 *
 * @param {{title:string, subtitle?:string, footer?:string, blocks:Array}} doc
 * @returns {Buffer}
 */
export function renderPdf({ title, subtitle, footer, blocks = [] }) {
  const all = [];
  if (title) all.push({ type: 'title', text: title });
  if (subtitle) all.push({ type: 'subtitle', text: subtitle });
  all.push({ type: 'rule' });
  all.push(...blocks);

  const pages = layout(all);
  const footerText = sanitiseText(footer ?? '');

  // Build the object list. Object 1 is the catalog, 2 the page tree, then one
  // object per page plus a matching content stream, then the two fonts.
  const objects = [];
  const pageIds = [];
  const contentIds = [];

  const pageCount = pages.length;
  // Layout: 1 catalog, 2 pages, 3 F1, 4 F2, then per page: page obj, content obj.
  for (let i = 0; i < pageCount; i += 1) {
    pageIds.push(5 + i * 2);
    contentIds.push(6 + i * 2);
  }

  objects[1] = `<< /Type /Catalog /Pages 2 0 R >>`;
  objects[2] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageCount} >>`;
  objects[3] = `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>`;
  objects[4] = `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>`;

  pages.forEach((page, i) => {
    const streamParts = [...page.ops];

    // Page number and footer, drawn last so they sit on top of nothing.
    const footerY = MARGIN.bottom - 24;
    streamParts.push(
      `0.55 0.57 0.60 rg BT /F1 8 Tf ${MARGIN.left} ${footerY} Td (${pdfString(footerText)}) Tj ET`,
    );
    const label = `Page ${page.pageNumber} of ${pageCount}`;
    const labelWidth = estimateWidth(label, 8);
    streamParts.push(
      `0.55 0.57 0.60 rg BT /F1 8 Tf ${PAGE.width - MARGIN.right - labelWidth} ${footerY} Td (${pdfString(label)}) Tj ET`,
    );

    const stream = streamParts.join('\n');
    objects[pageIds[i]] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE.width} ${PAGE.height}] `
      + `/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentIds[i]} 0 R >>`;
    objects[contentIds[i]] = `<< /Length ${Buffer.byteLength(stream, 'latin1')} >>\nstream\n${stream}\nendstream`;
  });

  // Serialise with a correct xref table. Readers will repair a broken xref, but
  // a document that needs repairing is not archival quality.
  let pdf = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';
  const offsets = [];
  for (let id = 1; id < objects.length; id += 1) {
    if (objects[id] == null) continue;
    offsets[id] = Buffer.byteLength(pdf, 'latin1');
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }
  const xrefOffset = Buffer.byteLength(pdf, 'latin1');
  const maxId = objects.length - 1;
  pdf += `xref\n0 ${maxId + 1}\n0000000000 65535 f \n`;
  for (let id = 1; id <= maxId; id += 1) {
    const off = offsets[id] ?? 0;
    pdf += `${String(off).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${maxId + 1} /Root 1 0 R /Info << /Title (${pdfString(title ?? 'Report')}) `
    + `/Producer (BECETTI SECURITY) >> >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return Buffer.from(pdf, 'latin1');
}

/**
 * Turn a stored report into PDF blocks.
 *
 * Reports are stored as `{sections, metrics}` by report-service, so this keeps
 * the console, the HTML export and the PDF showing the same evidence.
 */
export function blocksFromReport(report, branding = {}) {
  const blocks = [];
  const metrics = report.metrics ?? {};
  const sections = report.sections ?? [];

  if (branding.supportEmail || branding.supportUrl) {
    blocks.push({ type: 'text', text: `Prepared by ${branding.brandName ?? 'BECETTI SECURITY'}. Support: ${branding.supportEmail ?? branding.supportUrl ?? ''}` });
    blocks.push({ type: 'spacer', height: 6 });
  }

  const metricKeys = Object.keys(metrics);
  if (metricKeys.length > 0) {
    blocks.push({ type: 'heading', text: 'Summary' });
    for (const key of metricKeys) {
      const value = metrics[key];
      if (value == null || typeof value === 'object') continue;
      blocks.push({ type: 'kv', label: humanise(key), value: String(value) });
    }
    blocks.push({ type: 'spacer', height: 8 });
  }

  for (const section of sections) {
    blocks.push({ type: 'rule' });
    blocks.push({ type: 'heading', text: section.title ?? 'Section' });
    if (section.summary) blocks.push({ type: 'text', text: section.summary });

    for (const item of section.items ?? []) {
      // Items are either {label, value} pairs or plain strings; both shapes
      // exist in the report service.
      if (item && typeof item === 'object') {
        blocks.push({ type: 'kv', label: humanise(item.label ?? item.title ?? ''), value: String(item.value ?? item.detail ?? '') });
      } else {
        blocks.push({ type: 'text', text: `- ${item}` });
      }
    }

    if (section.note) {
      blocks.push({ type: 'spacer', height: 4 });
      blocks.push({ type: 'text', text: section.note });
    }
  }

  if (branding.legalFooter) {
    blocks.push({ type: 'rule' });
    blocks.push({ type: 'text', text: branding.legalFooter });
  }

  return blocks;
}

function humanise(key) {
  return String(key)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .replace(/^./, (c) => c.toUpperCase());
}
