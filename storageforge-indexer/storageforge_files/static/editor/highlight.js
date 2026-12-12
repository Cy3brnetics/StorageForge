// The editor engine's highlighter: our own incremental tokenizer (no TextMate grammars, no library). A grammar is a table of states,
// each a list of [regular expression, token class, next state]. A line is tokenised from the state the line before it ended in, and the
// state each line ends in is kept, so an edit re-tokenises from its line only until a line ends in the same state as before. Token
// classes map to CSS: key, str, com, num, kw, var, op, head.

const KW = words => new RegExp('\\b(?:' + words.split(' ').join('|') + ')\\b');
const STR_D = /"(?:[^"\\]|\\.)*"?/, STR_S = /'(?:[^'\\]|\\.)*'?/, NUM = /\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/;

const shell = {
  root: [[/#.*/, 'com'], [STR_D, 'str'], [STR_S, 'str'], [/\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9@#?*$!-]/, 'var'],
    [KW('if then else elif fi for while until do done case esac in function return local export readonly set unset exit shift trap'), 'kw'],
    [NUM, 'num'], [/<<-?\s*'?([A-Za-z_]+)'?/, 'op']],
};
const yaml = {
  root: [[/#.*/, 'com'], [/^(\s*-\s+)?[A-Za-z0-9_.\/-]+(?=\s*:(\s|$))/, 'key'], [/^---|^\.\.\./, 'op'], [STR_D, 'str'], [STR_S, 'str'],
    [/\b(?:true|false|null|yes|no|on|off)\b/, 'kw'], [NUM, 'num'], [/[&*][A-Za-z0-9_-]+|![A-Za-z!]+/, 'var'], [/[|>][-+]?\s*$/, 'op']],
};
const json = { root: [[/"(?:[^"\\]|\\.)*"(?=\s*:)/, 'key'], [STR_D, 'str'], [/\b(?:true|false|null)\b/, 'kw'], [/-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/, 'num']] };
const ini = {
  root: [[/^\s*[;#].*/, 'com'], [/^\s*\[[^\]]*\]/, 'head'], [/^\s*[A-Za-z0-9_.\-]+(?=\s*=)/, 'key'], [STR_D, 'str'], [STR_S, 'str'],
    [/\b(?:true|false|yes|no)\b/, 'kw'], [NUM, 'num']],
};
const toml = { root: [[/#.*/, 'com'], [/^\s*\[\[?[^\]]*\]\]?/, 'head'], [/^\s*[A-Za-z0-9_."-]+(?=\s*=)/, 'key'],
  [/"""/, 'str', 'mstr'], [STR_D, 'str'], [STR_S, 'str'], [/\b(?:true|false)\b/, 'kw'], [NUM, 'num']],
  mstr: [[/[^"]*"""/, 'str', 'root'], [/.*/, 'str']] };
const python = {
  root: [[/#.*/, 'com'], [/[rbfu]{0,2}"""/, 'str', 'tq'], [/[rbfu]{0,2}'''/, 'str', 'tq1'], [/[rbfu]{0,2}"(?:[^"\\]|\\.)*"?/, 'str'],
    [/[rbfu]{0,2}'(?:[^'\\]|\\.)*'?/, 'str'], [/@[A-Za-z_][\w.]*/, 'var'],
    [KW('def class return if elif else for while in not and or is import from as with try except finally raise yield lambda pass break continue global nonlocal async await None True False'), 'kw'],
    [NUM, 'num']],
  tq: [[/[^]*?"""/, 'str', 'root'], [/.*/, 'str']],
  tq1: [[/[^]*?'''/, 'str', 'root'], [/.*/, 'str']],
};
const js = {
  root: [[/\/\/.*/, 'com'], [/\/\*/, 'com', 'block'], [STR_D, 'str'], [STR_S, 'str'], [/`/, 'str', 'tpl'],
    [KW('const let var function return if else for while do switch case break continue new class extends import export from default try catch finally throw typeof instanceof in of async await yield this null undefined true false'), 'kw'],
    [NUM, 'num']],
  block: [[/[^]*?\*\//, 'com', 'root'], [/.*/, 'com']],
  tpl: [[/(?:[^`\\]|\\.)*`/, 'str', 'root'], [/.*/, 'str']],
};
const markdown = {
  root: [[/^#{1,6}\s.*/, 'head'], [/^```.*/, 'op', 'code'], [/^\s*(?:[-*+]|\d+\.)\s/, 'op'], [/^>.*/, 'com'], [/`[^`]*`/, 'str'],
    [/\*\*[^*]+\*\*|__[^_]+__/, 'kw'], [/\[[^\]]*\]\([^)]*\)/, 'var']],
  code: [[/^```\s*$/, 'op', 'root'], [/.*/, 'str']],
};
const nginx = { root: [[/#.*/, 'com'], [STR_D, 'str'], [STR_S, 'str'], [/\$[A-Za-z_][A-Za-z0-9_]*/, 'var'],
  [/^\s*[a-z_]+(?=\s|;|\{)/, 'key'], [/\b(?:on|off)\b/, 'kw'], [NUM, 'num'], [/[{};]/, 'op']] };
const dockerfile = { root: [[/#.*/, 'com'], [/^\s*(?:FROM|RUN|CMD|LABEL|EXPOSE|ENV|ADD|COPY|ENTRYPOINT|VOLUME|USER|WORKDIR|ARG|ONBUILD|STOPSIGNAL|HEALTHCHECK|SHELL)\b/i, 'kw'],
  [STR_D, 'str'], [STR_S, 'str'], [/\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*/, 'var'], [/\bAS\b/i, 'kw']] };
const sql = { root: [[/--.*/, 'com'], [/\/\*/, 'com', 'block'], [STR_S, 'str'],
  [new RegExp('\\b(?:' + 'select from where insert into values update set delete create table index view drop alter add column primary key foreign references not null unique default and or in is like join left right inner outer on group by order having limit offset as distinct union all case when then else end begin commit rollback trigger'.split(' ').join('|') + ')\\b', 'i'), 'kw'], [NUM, 'num']],
  block: [[/[^]*?\*\//, 'com', 'root'], [/.*/, 'com']] };
const hcl = { root: [[/#.*|\/\/.*/, 'com'], [/\/\*/, 'com', 'block'], [STR_D, 'str'], [/^\s*[A-Za-z0-9_-]+(?=\s*=)/, 'key'],
  [/^\s*(?:resource|data|variable|output|module|provider|terraform|locals)\b/, 'kw'], [/\b(?:true|false|null)\b/, 'kw'], [NUM, 'num']],
  block: [[/[^]*?\*\//, 'com', 'root'], [/.*/, 'com']] };

export const GRAMMARS = { shell, yaml, json, ini, toml, python, javascript: js, markdown, nginx, dockerfile, sql, hcl, systemd: ini, compose: yaml, text: { root: [] } };

const BY_NAME = [
  [/(^|\/)(Dockerfile|Containerfile)(\.[\w-]+)?$/i, 'dockerfile'], [/(^|\/)(docker-)?compose[\w.-]*\.ya?ml$/i, 'compose'],
  [/\.(sh|bash|zsh|ksh)$|(^|\/)\.(bashrc|profile|bash_profile|zshrc)$/, 'shell'], [/\.ya?ml$/i, 'yaml'], [/\.json$/i, 'json'],
  [/\.toml$/i, 'toml'], [/\.(ini|cfg|conf\.d|properties)$|(^|\/)smb\.conf$/i, 'ini'],
  [/\.(service|socket|timer|mount|automount|target|path|slice|network|netdev|link)$/, 'systemd'], [/nginx.*\.conf$|\/nginx\//, 'nginx'],
  [/\.py$/, 'python'], [/\.(m?js|cjs|ts)$/, 'javascript'], [/\.(md|markdown)$/i, 'markdown'], [/\.sql$/i, 'sql'], [/\.(tf|hcl|tfvars)$/, 'hcl'],
];

export function languageOf(name, firstLine = '') {
  for (const [re, lang] of BY_NAME) if (re.test(name)) return lang;
  if (/^#!.*\b(ba|z|k|da)?sh\b/.test(firstLine)) return 'shell';
  if (/^#!.*python/.test(firstLine)) return 'python';
  if (/^#!.*node/.test(firstLine)) return 'javascript';
  if (/^---\s*$/.test(firstLine)) return 'yaml';
  if (/^\s*[{[]/.test(firstLine)) return 'json';
  return 'text';
}

function sticky(re) { return new RegExp(re.source, re.flags.replace('g', '').replace('y', '') + 'y'); }

export class Highlighter {
  constructor(lang) {
    const g = GRAMMARS[lang] || GRAMMARS.text;
    this.lang = GRAMMARS[lang] ? lang : 'text';
    this.states = {};
    for (const [name, rules] of Object.entries(g)) this.states[name] = rules.map(([re, cls, next]) => [sticky(re), cls, next]);
    this.ends = [];          // the state each line ends in, as far as tokenised
  }

  tokenize(line, state = 'root') {
    // [[start, end, class], ...] and the state the line ends in. A line is never longer than the view shows it.
    const tokens = []; let pos = 0;
    const text = line.length > 10000 ? line.slice(0, 10000) : line;
    while (pos < text.length) {
      const rules = this.states[state] || this.states.root || [];
      let hit = false;
      for (const [re, cls, next] of rules) {
        re.lastIndex = pos;
        const m = re.exec(text);
        if (m && m[0].length) {
          if (pos > 0 && /^\^/.test(re.source) && !/^\s*$/.test(text.slice(0, pos))) continue;   // a ^ rule only at the line's start
          tokens.push([pos, pos + m[0].length, cls]);
          pos += m[0].length;
          if (next) state = next;
          hit = true;
          break;
        }
      }
      if (!hit) pos++;
    }
    return { tokens, state };
  }

  stateBefore(lineNo, getLine) {
    // the state line lineNo starts in, tokenising from the last line whose end state is known
    let i = Math.min(this.ends.length, lineNo);
    let state = i ? this.ends[i - 1] : 'root';
    for (; i < lineNo; i++) { state = this.tokenize(getLine(i), state).state; this.ends[i] = state; }
    return state;
  }

  invalidateFrom(lineNo) { this.ends.length = Math.min(this.ends.length, lineNo); }
}
