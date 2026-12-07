import type { DocBlock, DocGuide } from './content';
import { escapeHtml } from '@siembox/ui/dom';

export interface SearchEntry {
  guideSlug: string;
  guideTitle: string;
  sectionId: string;
  sectionHeading: string;
  bodyText: string;
  codeText: string;
  fullLower: string;
  titleLower: string;
  headingLower: string;
  codeLower: string;
}

export interface SearchResult {
  entry: SearchEntry;
  matchKind: 'guide' | 'heading' | 'body' | 'code';
  headingHtml: string;
  snippetHtml: string;
  score: number;
}

function stripInlineTicks(raw: string): string {
  return raw.replace(/`([^`]+)`/g, '$1');
}

function extractBlockText(blocks: DocBlock[]): { body: string; code: string } {
  const bodyParts: string[] = [];
  const codeParts: string[] = [];

  for (const b of blocks) {
    switch (b.type) {
      case 'p':
        bodyParts.push(stripInlineTicks(b.text));
        break;
      case 'list':
        for (const item of b.items) bodyParts.push(stripInlineTicks(item));
        break;
      case 'table':
        bodyParts.push(b.headers.map(stripInlineTicks).join(' '));
        for (const row of b.rows) bodyParts.push(row.map(stripInlineTicks).join(' '));
        break;
      case 'callout':
        bodyParts.push(`${stripInlineTicks(b.title)} ${stripInlineTicks(b.text)}`);
        break;
      case 'code':
        if (b.title) bodyParts.push(stripInlineTicks(b.title));
        codeParts.push(b.code);
        break;
    }
  }

  return {
    body: bodyParts.join(' ').replace(/\s+/g, ' ').trim(),
    code: codeParts.join('\n').trim(),
  };
}

export function buildSearchIndex(guides: DocGuide[]): SearchEntry[] {
  const entries: SearchEntry[] = [];
  for (const guide of guides) {
    for (const section of guide.sections) {
      const { body, code } = extractBlockText(section.blocks);
      const bodyWithSummary =
        section === guide.sections[0] ? `${guide.summary} ${body}`.trim() : body;
      const titleLower = guide.title.toLowerCase();
      const headingLower = section.heading.toLowerCase();
      const codeLower = code.toLowerCase();
      const fullLower = `${titleLower} ${headingLower} ${bodyWithSummary.toLowerCase()} ${codeLower}`;

      entries.push({
        guideSlug: guide.slug,
        guideTitle: guide.title,
        sectionId: section.id,
        sectionHeading: section.heading,
        bodyText: bodyWithSummary,
        codeText: code,
        fullLower,
        titleLower,
        headingLower,
        codeLower,
      });
    }
  }
  return entries;
}

function markRawText(raw: string, tokens: string[]): string {
  if (!raw || tokens.length === 0) return escapeHtml(raw);
  const lower = raw.toLowerCase();
  const spans: Array<[number, number]> = [];

  for (const tok of tokens) {
    if (!tok) continue;
    let pos = 0;
    while (pos < lower.length) {
      const idx = lower.indexOf(tok, pos);
      if (idx === -1) break;
      spans.push([idx, idx + tok.length]);
      pos = idx + tok.length;
    }
  }

  if (spans.length === 0) return escapeHtml(raw);
  spans.sort((a, b) => a[0] - b[0] || b[1] - a[1]);

  const merged: Array<[number, number]> = [];
  for (const [s, e] of spans) {
    const prev = merged[merged.length - 1];
    if (prev && s <= prev[1]) {
      prev[1] = Math.max(prev[1], e);
    } else {
      merged.push([s, e]);
    }
  }

  let out = '';
  let cursor = 0;
  for (const [s, e] of merged) {
    if (s > cursor) out += escapeHtml(raw.slice(cursor, s));
    out += `<mark>${escapeHtml(raw.slice(s, e))}</mark>`;
    cursor = e;
  }
  if (cursor < raw.length) out += escapeHtml(raw.slice(cursor));
  return out;
}

function highlightSnippet(text: string, tokens: string[], maxLen = 148): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (!normalized) return '';
  const lower = normalized.toLowerCase();

  let firstIdx = -1;
  for (const tok of tokens) {
    const idx = lower.indexOf(tok);
    if (idx !== -1 && (firstIdx === -1 || idx < firstIdx)) {
      firstIdx = idx;
    }
  }

  let start = 0;
  if (firstIdx > 44) {
    start = Math.max(0, firstIdx - 38);
  }
  let slice = normalized.slice(start, start + maxLen);
  if (start > 0) slice = `…${slice}`;
  if (start + maxLen < normalized.length) slice = `${slice}…`;

  return markRawText(slice, tokens);
}

export function searchDocs(entries: SearchEntry[], rawQuery: string, limit = 16): SearchResult[] {
  const query = rawQuery.trim().toLowerCase();
  if (!query) {
    // Return first section of each guide for instant navigation when opening Ctrl+K.
    const seen = new Set<string>();
    const defaults: SearchResult[] = [];
    for (const entry of entries) {
      if (seen.has(entry.guideSlug)) continue;
      seen.add(entry.guideSlug);
      defaults.push({
        entry,
        matchKind: 'guide',
        headingHtml: escapeHtml(entry.sectionHeading),
        snippetHtml: highlightSnippet(entry.bodyText, [], 128),
        score: 1,
      });
    }
    return defaults;
  }

  const tokens = query.split(/\s+/).filter(Boolean);
  const results: SearchResult[] = [];

  for (const entry of entries) {
    if (!tokens.every((t) => entry.fullLower.includes(t))) continue;

    let score = 0;
    let matchKind: SearchResult['matchKind'] = 'body';

    if (entry.headingLower.includes(query)) {
      score += 120;
      matchKind = 'heading';
    } else if (tokens.every((t) => entry.headingLower.includes(t))) {
      score += 80;
      matchKind = 'heading';
    }

    if (entry.titleLower.includes(query)) {
      score += 65;
      if (matchKind === 'body') matchKind = 'guide';
    } else if (tokens.some((t) => entry.titleLower.includes(t))) {
      score += 25;
    }

    const bodyLower = entry.bodyText.toLowerCase();
    const inBody = tokens.some((t) => bodyLower.includes(t));
    const inCode = tokens.some((t) => entry.codeLower.includes(t));

    if (inBody) score += 30;
    if (inCode) {
      score += 22;
      if (!inBody && matchKind === 'body') matchKind = 'code';
    }

    const snippetSource =
      matchKind === 'code' || (!inBody && inCode) ? entry.codeText : entry.bodyText;

    results.push({
      entry,
      matchKind,
      headingHtml: markRawText(entry.sectionHeading, tokens),
      snippetHtml: highlightSnippet(snippetSource, tokens),
      score,
    });
  }

  results.sort((a, b) => b.score - a.score);
  return results.slice(0, limit);
}
