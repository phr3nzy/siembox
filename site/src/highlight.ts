/**
 * Zero-dependency syntax highlighter for siembox.com code blocks.
 * Rule sources must not contain capture groups.
 */

type Rule = readonly [cls: string, re: RegExp];

const STRING = /"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/;
const HASH_COMMENT = /#[^\n]*/;
const SLASH_COMMENT = /\/\/[^\n]*/;

const LANGS: Record<string, readonly Rule[]> = {
  siql: [
    ['comment', HASH_COMMENT],
    ['string', STRING],
    ['source', /\b(?:logs|spans|traces|metrics|signals|findings|scans|stories|audit)\b/],
    [
      'keyword',
      /\b(?:where|search|parse|json|stats|sort|by|limit|fields|as|and|or|not|in|contains|startswith|endswith|matches|desc|asc)\b/,
    ],
    ['func', /\b[a-z_][a-z_0-9]*(?=\()/],
    [
      'field',
      /\b(?:attrs|resource)\.[\w.]+|\b(?:trace_id|span_id|severity|service|kind|timestamp|duration_ns|body|host|status_code|actor_type|actor_id|action|rule_id|entity_id|seq|fails)\b/,
    ],
    ['number', /\b\d+(?:\.\d+)?(?:ms|ns|us|µs|s|m|h|d|w)?\b/],
    ['op', /==|!=|>=|<=|[|<>]/],
  ],
  yaml: [
    ['comment', HASH_COMMENT],
    ['string', STRING],
    ['key', /^[ \t]*(?:-[ \t]+)?[A-Za-z_][\w.|-]*(?=:)/],
    ['bool', /\b(?:true|false|null)\b/],
    ['number', /\b\d+(?:\.\d+)?[smhd]?\b/],
    ['op', /[[\]{}]/],
  ],
  json: [
    ['comment', SLASH_COMMENT],
    ['key', /"(?:[^"\\\n]|\\.)*"(?=\s*:)/],
    ['string', STRING],
    ['bool', /\b(?:true|false|null)\b/],
    ['number', /-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/],
    ['op', /[[\]{}:,]/],
  ],
  ts: [
    ['comment', SLASH_COMMENT],
    ['string', /`(?:[^`\\]|\\.)*`|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/],
    ['keyword', /\b(?:import|from|export|async|await|const|let|return|function|if|else|new)\b/],
    ['func', /\b[A-Za-z_$][\w$]*(?=\()/],
    ['number', /\b\d+(?:\.\d+)?\b/],
    ['op', /=>|===|!==|==|!=|&&|\|\|/],
  ],
  bash: [
    ['comment', /(?<!\S)#[^\n]*/],
    ['string', STRING],
    ['url', /https?:\/\/[^\s'")]+/],
    ['var', /\b[A-Z][A-Z0-9_]*(?==)/],
    ['cmd', /(?:^[ \t]*|(?<=&&\s))(?:\.\/)?\w[\w./-]*/],
    ['flag', /(?<!\S)--?[A-Za-z][\w-]*/],
    ['number', /\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/],
    ['op', /&&|\\|->|\|/],
  ],
};

const COMPILED = new Map<string, { re: RegExp; classes: string[] }>();

function compile(lang: string): { re: RegExp; classes: string[] } | undefined {
  const cached = COMPILED.get(lang);
  if (cached) return cached;
  const rules = LANGS[lang];
  if (!rules) return undefined;
  const entry = {
    re: new RegExp(rules.map(([, r]) => `(${r.source})`).join('|'), 'gm'),
    classes: rules.map(([cls]) => cls),
  };
  COMPILED.set(lang, entry);
  return entry;
}

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function highlight(lang: string, code: string): string {
  const compiled = compile(lang);
  if (!compiled) return escapeHtml(code);
  const { re, classes } = compiled;
  re.lastIndex = 0;
  let out = '';
  let last = 0;
  for (const m of code.matchAll(re)) {
    const idx = m.findIndex((g, i) => i > 0 && g !== undefined) - 1;
    const start = m.index ?? 0;
    out += escapeHtml(code.slice(last, start));
    out += `<span class="tok-${classes[idx]}">${escapeHtml(m[0])}</span>`;
    last = start + m[0].length;
  }
  return out + escapeHtml(code.slice(last));
}

export function highlightAll(root: ParentNode): void {
  root.querySelectorAll<HTMLElement>('pre[data-lang]').forEach((el) => {
    el.innerHTML = highlight(el.dataset.lang ?? '', el.textContent ?? '');
  });
}
