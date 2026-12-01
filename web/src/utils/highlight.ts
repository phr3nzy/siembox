import { highlightSiql } from './siql';

type Rule = readonly [cls: string, re: RegExp];

const STRING = /"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/;
const HASH_COMMENT = /#[^\n]*/;

const LANGS: Record<string, readonly Rule[]> = {
  json: [
    ['key', /"(?:[^"\\\n]|\\.)*"(?=\s*:)/],
    ['string', STRING],
    ['bool', /\b(?:true|false|null)\b/],
    ['number', /-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/],
    ['op', /[[\]{}:,]/],
  ],
  yaml: [
    ['comment', HASH_COMMENT],
    ['op', /^[ \t]*-(?=[ \t]|$)/],
    ['string', STRING],
    ['string', /\bhttps?:\/\/[^\s'"#]+/],
    ['key', /(?<=^|[ \t])[A-Za-z_@"][\w./|"@'-]*(?=:(?:[ \t]|$))/],
    ['bool', /\b(?:true|false|null|yes|no|on|off)\b/i],
    ['number', /\b\d+(?:\.\d+)?(?:ms|[smhd%])?\b/],
    ['op', /[:[\]{},]|---|^\.\.\.$/],
  ],
  toml: [
    ['comment', HASH_COMMENT],
    ['source', /^\[[^\]]+\]/],
    ['string', STRING],
    ['key', /^[ \t]*[A-Za-z_][\w.-]*(?=\s*=)/],
    ['bool', /\b(?:true|false)\b/],
    ['number', /\b\d+(?:\.\d+)?\b/],
  ],
  siql: [
    ['comment', HASH_COMMENT],
    ['string', STRING],
    ['source', /\b(?:logs|spans|metrics|signals|findings|stories)\b/],
    ['keyword', /\b(?:where|search|parse|json|stats|sort|by|limit|fields|as|and|or|not|desc|asc)\b/],
    ['func', /\b[a-z_][a-z_0-9]*(?=\()/],
    ['field', /\b(?:attrs|resource)\.[\w.]+|\b(?:trace_id|span_id|severity|service|kind|timestamp|duration_ns|body|host|status_code|primary_actor|signal_count|affected_services)\b/],
    ['number', /\b\d+(?:\.\d+)?(?:ms|ns|s|m|h|d)?\b/],
    ['op', /==|!=|>=|<=|=~|[|<>]/],
  ],
  typescript: [
    ['comment', /\/\/[^\n]*|\/\*[\s\S]*?\*\//],
    ['string', /`(?:[^`\\]|\\.)*`|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/],
    [
      'keyword',
      /\b(?:async|await|const|let|var|function|return|if|else|for|while|try|catch|throw|new|import|export|from|type|interface|class|extends|implements|private|public|readonly|default|switch|case|break)\b/,
    ],
    ['bool', /\b(?:true|false|null|undefined)\b/],
    ['func', /\b[A-Za-z_][\w$]*(?=\()/],
    ['number', /\b\d+(?:\.\d+)?\b/],
    ['op', /=>|===|!==|==|!=|<=|>=|[{}()[\].,;:+\-*/=<>!&|?]/],
  ],
  hcl: [
    ['comment', /(?:#|\/\/)[^\n]*/],
    ['string', STRING],
    ['keyword', /\b(?:resource|data|variable|output|locals|module|provider|terraform|ingress|egress|dynamic|for_each)\b/],
    ['key', /^[ \t]*[A-Za-z_][\w-]*(?=\s*=)/],
    ['bool', /\b(?:true|false|null)\b/],
    ['number', /\b\d+(?:\.\d+)?\b/],
    ['op', /[{}[\]=]/],
  ],
  go: [
    ['comment', /\/\/[^\n]*|\/\*[\s\S]*?\*\//],
    ['string', /`[^`]*`|"(?:[^"\\\n]|\\.)*"/],
    [
      'keyword',
      /\b(?:package|import|func|return|if|else|for|range|switch|case|default|type|struct|interface|var|const|defer|go|select|chan|map|make|new|error)\b/,
    ],
    ['bool', /\b(?:true|false|nil|iota)\b/],
    ['func', /\b[A-Za-z_]\w*(?=\()/],
    ['number', /\b\d+(?:\.\d+)?\b/],
    ['op', /:=|==|!=|<=|>=|<-|[{}()[\].,;:+*\-/=<>!&|]/],
  ],
  python: [
    ['comment', HASH_COMMENT],
    ['string', STRING],
    [
      'keyword',
      /\b(?:def|class|return|if|elif|else|for|while|in|not|and|or|import|from|as|try|except|finally|with|raise|pass|yield|async|await|lambda)\b/,
    ],
    ['bool', /\b(?:True|False|None)\b/],
    ['func', /\b[A-Za-z_]\w*(?=\()/],
    ['number', /\b\d+(?:\.\d+)?\b/],
    ['op', /==|!=|<=|>=|[{}()[\].,;:=+\-*/<>]/],
  ],
  bash: [
    ['comment', /(?<!\S)#[^\n]*/],
    ['string', STRING],
    ['url', /https?:\/\/[^\s'")]+/],
    ['var', /\b[A-Z][A-Z0-9_]*(?==)/],
    ['cmd', /(?:^[ \t]*|(?<=&&\s))(?:\.\/)?\w[\w./-]*/],
    ['flag', /(?<!\S)--?[A-Za-z][\w-]*/],
    ['number', /\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/],
    ['op', /&&|\\|\|/],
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

function esc(raw: string): string {
  return raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function highlightCode(lang: string, code: string): string {
  if (lang === 'siql') return highlightSiql(code);
  const compiled = compile(lang);
  if (!compiled) return esc(code);
  const { re, classes } = compiled;
  re.lastIndex = 0;
  let out = '';
  let last = 0;
  for (const m of code.matchAll(re)) {
    const idx = m.findIndex((g, i) => i > 0 && g !== undefined) - 1;
    const start = m.index ?? 0;
    out += esc(code.slice(last, start));
    out += `<span class="tok-${classes[idx]}">${esc(m[0])}</span>`;
    last = start + m[0].length;
  }
  return out + esc(code.slice(last));
}
