import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * The Further reading list lives in src/reading.json. scripts/reading-sync.mjs (the standard copy shared by
 * every lab) writes it into two places: the static section in index.html (so it reads without JavaScript) and
 * the README. These tests fail when an entry breaks the lab's rules or either copy drifts;
 * `npm run reading:write` rewrites both from the data.
 *
 * Each entry's label names the panels (tab names) that draw on the paper, and its note has one
 * "Panel: why" part per panel, in the same order.
 */

interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

const root = resolve(__dirname, '..');
const records = JSON.parse(readFileSync(resolve(root, 'src/reading.json'), 'utf8')) as ReadingRecord[];
const html = readFileSync(resolve(root, 'index.html'), 'utf8');
const panelsOf = (record: ReadingRecord): string[] => record.label.split(', ');
const linkOf = (record: ReadingRecord): string => (record.doi ? `https://doi.org/${record.doi}` : record.officialSource!);

// The tab names a reader sees and a screen reader announces: each tab's text without its aria-hidden parts.
const tabNames = new Set(
  [...html.matchAll(/<button\b[^>]*\brole="tab"[^>]*>([\s\S]*?)<\/button>/g)].map((m) =>
    m[1]
      .replace(/<span\b[^>]*aria-hidden="true"[^>]*>[\s\S]*?<\/span>/g, '')
      .replace(/<[^>]+>/g, '')
      .replace(/\s+/g, ' ')
      .trim(),
  ),
);

const START = '<!-- BEGIN GENERATED FURTHER READING -->';
const END = '<!-- END GENERATED FURTHER READING -->';
function between(text: string): string {
  const a = text.indexOf(START);
  const b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error(`markers ${START} … ${END} not found`);
  return text.slice(a + START.length, b);
}
const escape = (value: string): string =>
  value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

describe('Further reading data', () => {
  it('cites papers only from panels that are tabs on the page, with a note for each', () => {
    // Six exhibits and the Challenge.
    expect(tabNames.size).toBe(7);
    for (const record of records) {
      const names = panelsOf(record);
      expect(record.note.startsWith(`${names[0]}: `), record.label).toBe(true);
      let from = 0;
      names.forEach((name, i) => {
        expect(tabNames, `${record.citation} names ${name}`).toContain(name);
        const start = record.note.indexOf(`${name}: `, from);
        expect(start, `${record.citation}: no note for ${name}`).toBeGreaterThanOrEqual(0);
        const next = i + 1 < names.length ? record.note.indexOf(`${names[i + 1]}: `, start) : record.note.length;
        expect(record.note.slice(start + name.length + 2, next).trim().length).toBeGreaterThan(40);
        from = start + 1;
      });
    }
  });

  it('lists every paper once, and every paper names at least one panel', () => {
    expect(records.length).toBeGreaterThan(0);
    const links = records.map((r) => linkOf(r).toLowerCase());
    expect(new Set(links).size).toBe(records.length);
    expect(new Set(records.map((r) => r.catalogId)).size).toBe(records.length);
    for (const record of records) expect(panelsOf(record).length).toBeGreaterThanOrEqual(1);
  });

  it('gives every paper a DOI or, failing that, an official https page, plus a catalog ID and a check date', () => {
    for (const record of records) {
      if (record.doi) {
        expect(record.doi).toMatch(/^10\.\d{4,9}\/\S+$/);
        expect(record.officialSource).toBeUndefined();
      } else {
        expect(record.officialSource).toMatch(/^https:\/\/(?!doi\.org)/);
        expect(record.linkLabel?.trim()).toBeTruthy();
        expect(record.noDoiReason?.trim()).toBeTruthy();
      }
      expect(record.catalogId).toMatch(/^(CL\d+|EP\d{4}-\d{4})$/);
      expect(record.checkedUtc).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
  });
});

describe('Further reading copies', () => {
  it('index.html and the README carry the generated list', () => {
    expect(() => execFileSync('node', [resolve(root, 'scripts/reading-sync.mjs'), 'check'], { stdio: 'pipe' })).not.toThrow();
    const section = between(html);
    const readme = between(readFileSync(resolve(root, 'README.md'), 'utf8'));
    for (const record of records) {
      expect(section).toContain(escape(record.citation));
      expect(section).toContain(escape(record.note));
      expect(readme).toContain(record.citation);
      expect(readme).toContain(record.note);
    }
  });

  it('every link in the section is a DOI resolver link or the paper’s own official page', () => {
    const hrefs = [...between(html).matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
    expect(hrefs).toEqual(records.map((r) => escape(linkOf(r))));
  });
});
