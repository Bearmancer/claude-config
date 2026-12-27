// Splits a command into the statements it runs, close enough to Bash or PowerShell to tell which program each one
// starts. uv-guard.mjs and OpenCode's guards share it. One pass, with a stack for ( ) and $( ), so the time
// grows with the length of the command.
//
// A statement is {name, args, words, redirects (the > targets), piped (reads the one before it), xargs}.
// {name: '('} and {name: ')'} surround code that runs in a subshell, where a cd does not last.

// programs and keywords that run the rest of their line, with the flags whose value is the next word
const WRAPPERS = new Map(
  Object.entries({
    sudo: '-u -g -h -p -C -D -R -T -r -t -U --user --group --host --prompt --chdir',
    env: '-u -C --unset --chdir',
    xargs: '-I -n -P -L -s -d -a -E --arg-file --delimiter --max-args --max-procs --max-chars',
    timeout: '-s -k --signal --kill-after',
    nice: '-n --adjustment',
    time: '-o -f',
    exec: '-a',
    npx: '-p --package',
    wsl: '-d -u --distribution --user --cd',
    command: '', builtin: '', nohup: '', winpty: '', then: '', do: '', else: '', elif: '', if: '', while: '', until: '', '!': '',
  }).map(([name, flags]) => [name, new Set(flags.split(' '))]),
);
const VARIABLE = /^(?:\[[^[\]]*(?:\[\])?\])*\$[\w:.{}]+$/;
const ASSIGNED = /^(?:\[[^[\]]*(?:\[\])?\])*\$[\w:.{}]+[-+*/]?=/;
const PWSH_VALUED = /^-(?:executionpolicy|ep|ex|workingdirectory|wd|windowstyle|w|outputformat|of|inputformat|if|version|v|configurationname|settingsfile)$/i;
// <<TAG, <<-TAG, <<'END-DOC', <<\EOF
const HEREDOC = /<<-?[ \t]*(?:'([^'\n]*)'|"([^"\n]*)"|(\\?[A-Za-z_][^\s;|&<>()'"`]*))/y;
const PLACEHOLDER = /\{[\w:-]*\}/y;
// how deep code strings, and ( ) inside ( ), are followed
const MAX_DEPTH = 10;
const MAX_NESTING = 50;

const programName = (w) => w.replace(/^.*[\\/]/, '').replace(/\.(?:exe|cmd|bat)$/i, '').toLowerCase();

export function statements(command, ps = false) {
  const out = [];
  split(String(command).replace(/\r\n?/g, '\n'), ps, out, { depth: 0, piped: false });
  return out;
}

// the text a pipeline stage hands on, when the command itself shows it
function echoed(words) {
  if (/^(?:echo|printf|print|write-output|write)$/.test(programName(words[0] ?? ''))) {
    return words.slice(1).join(' ').replace(/^(?:-\w+ )+/, '').replaceAll('\\n', '\n');
  }
  return words.length === 1 ? words[0] : '';
}

// finds the next line at or after a position that holds only the heredoc tag
function lineFinder(src) {
  let lines;
  return (tag, after) => {
    if (!lines) {
      lines = new Map();
      for (const m of src.matchAll(/^[ \t]*([^\s()]+)[ \t]*(?=\)|$)/gm)) {
        if (!lines.has(m[1])) lines.set(m[1], { next: 0, list: [] });
        lines.get(m[1]).list.push({ from: m.index, to: m.index + m[0].length });
      }
    }
    const found = lines.get(tag);
    while (found && found.list[found.next]?.from < after) found.next++;
    return found?.list[found.next];
  };
}

const blank = () => ({ words: [], redirects: [], word: null, redirect: null, quoted: false, braces: 0, stdin: null, test: false });

function split(src, ps, out, start) {
  let s = blank();
  // the current pipeline, and the text its next stage is fed
  let line = { id: 0, piped: start.piped, fed: '' };
  let pipelines = 0;
  let heredocs = [];
  const shellReads = new Set(); // pipelines a shell takes its code from
  const stack = []; // what a ( ), $( ) or ` ` interrupted
  const findLine = lineFinder(src);
  const unclosed = new Set();
  const escape = ps ? '`' : '\\';

  const add = (text) => { s.word = (s.word ?? '') + text; };
  const endWord = () => {
    if (s.word === null) return;
    if (s.redirect === '>') s.redirects.push(s.word);
    else if (s.redirect === '<<<') s.stdin = s.word;
    else if (!s.redirect) {
      if (!ps && s.word === '[[' && (!s.words.length || WRAPPERS.has(s.words.at(-1)))) s.test = true;
      else if (s.word === ']]') s.test = false;
      s.words.push(s.word);
    }
    s.word = s.redirect = null;
    s.braces = 0;
  };
  // ends the statement; 'new' ends the pipeline too, 'pipe' hands the output on
  const end = (next) => {
    endWord();
    if (s.words.length || s.redirects.length) {
      const reads = emit(s.words, s.redirects, { ps, out, depth: start.depth, piped: line.piped, stdin: s.stdin ?? line.fed });
      if (reads) shellReads.add(line.id);
    }
    if (next === 'new') line = { id: ++pipelines, piped: false, fed: '' };
    else if (next === 'pipe') line = { id: line.id, piped: true, fed: echoed(s.words) };
    s.words = [];
    s.redirects = [];
    s.redirect = s.stdin = null;
    s.test = false;
  };
  const open = (close, from) => {
    if (stack.length >= MAX_NESTING) return end();
    stack.push({ s, line, close, from });
    s = blank();
    line = { id: ++pipelines, piped: line.piped, fed: '' };
    out.push({ name: '(' });
  };
  const shut = (to) => {
    end();
    out.push({ name: ')' });
    const outer = stack.pop();
    ({ s, line } = outer);
    // a substitution stays part of the word it is written in
    if (s.quoted || s.word !== null) add(src.slice(outer.from, to + 1));
    else s.redirect = null; // <( ) and >( ) are themselves the target
  };
  // skips the heredoc bodies that start after the newline at i; a body is code only when a shell reads it
  const bodies = (i) => {
    for (const doc of heredocs) {
      const close = findLine(doc.tag, i + 1);
      if (!close) continue; // no closing line: what follows is read as commands
      if (shellReads.has(doc.pipe) && start.depth < MAX_DEPTH) {
        out.push({ name: '(' });
        split(src.slice(i + 1, close.from), ps, out, { depth: start.depth + 1, piped: false });
        out.push({ name: ')' });
      }
      i = src[close.to] === ')' ? close.to - 1 : close.to;
    }
    heredocs = [];
    return i;
  };
  // where Bash's (( )) that opens at i ends, or -1 when it is two subshells: there > compares
  let unclosedSum = false;
  const sumEnd = (i) => {
    if (ps || unclosedSum || src[i + 1] !== '(') return -1;
    let depth = 0;
    let inner = -1; // where the second ( closes
    for (let j = i; j < src.length; j++) {
      if (src[j] === '(') depth++;
      else if (src[j] === ')') {
        depth--;
        if (depth === 1 && inner < 0) inner = j;
        else if (depth === 0) return inner === j - 1 ? j : -1;
      }
    }
    unclosedSum = true;
    return -1;
  };
  const hereStringEnd = (quote, from) => {
    if (unclosed.has(quote)) return -1;
    const at = src.indexOf('\n' + quote + '@', from);
    if (at < 0) unclosed.add(quote);
    return at;
  };

  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    const n = src[i + 1];
    const closer = stack.at(-1)?.close;

    if (s.quoted) {
      // '"' is a string, '@' a PowerShell @" "@ here-string; $( ) runs inside both
      if (s.quoted === '@' && c === '\n' && src.startsWith('"@', i + 1)) { s.quoted = false; i += 2; }
      else if (s.quoted === '"' && c === '"') {
        if (ps && n === '"') { add('"'); i++; } else s.quoted = false;
      } else if (c === escape && (ps || /["$`\\\n]/.test(n ?? ''))) {
        if (n !== '\n') add(n ?? '');
        i++;
      } else if (c === '$' && n === '(') {
        const j = sumEnd(i + 1);
        if (j < 0) { open(')', i); i++; } else i = j;
      }
      else if (c === '`') open('`', i);
      else add(c);
    } else if (c === "'") {
      const j = src.indexOf("'", i + 1);
      const stop = j < 0 ? src.length : j;
      add(src.slice(i + 1, stop));
      i = stop;
    } else if (c === '"') { add(''); s.quoted = '"'; }
    else if (c === '$' && n === "'" && !ps) {
      let j = i + 2;
      while (j < src.length && src[j] !== "'") j += src[j] === '\\' ? 2 : 1;
      add(src.slice(i + 2, j).replace(/\\(.)/g, '$1'));
      i = j;
    } else if (c === '@' && (n === '"' || n === "'") && src[i + 2] === '\n' && hereStringEnd(n, i + 2) >= 0) {
      // a here-string is data in either dialect: Bash never writes @' before a line break
      if (n === '"') { add(''); s.quoted = '@'; i++; }
      else {
        const j = hereStringEnd(n, i + 2);
        add(src.slice(i + 3, j));
        i = j + 2;
      }
    } else if (c === escape) {
      if (n !== '\n') add(n ?? '');
      i++;
    } else if (c === '#' && s.word === null) {
      const j = src.indexOf('\n', i);
      i = j < 0 ? src.length : j - 1;
    } else if (c === '<' && n === '#' && ps) {
      endWord();
      const j = src.indexOf('#>', i + 2);
      i = j < 0 ? src.length : j + 1;
    } else if (c === ' ' || c === '\t') endWord();
    else if (s.test && s.word !== ']]' && /[|&<>()]/.test(c)) add(c); // [[ a > b && c ]] compares
    else if (c === '\n') {
      end('new');
      if (heredocs.length) i = bodies(i);
    } else if (c === ';') end('new');
    else if (c === '|') {
      if (n === '|') { i++; end('new'); } else end('pipe');
    } else if (c === '&') {
      if (n === '>') endWord();
      else { if (n === '&') i++; end('new'); }
    } else if (c === '>') {
      if (s.word !== null && /^[\d*]$/.test(s.word)) s.word = null;
      else endWord();
      if (src[i + 1] === '>') i++;
      if (src[i + 1] === '&' && /[\d-]/.test(src[i + 2] ?? '')) { i += 2; continue; }
      if (src[i + 1] === '&' || src[i + 1] === '|') i++;
      s.redirect = '>';
    } else if (c === '<') {
      endWord();
      if (n !== '<') s.redirect = '<';
      else if (src[i + 2] === '<') { s.redirect = '<<<'; i += 2; }
      else {
        HEREDOC.lastIndex = i;
        const m = HEREDOC.exec(src);
        if (m) heredocs.push({ tag: m[1] ?? m[2] ?? m[3].replaceAll('\\', ''), pipe: line.id });
        i += m ? m[0].length - 1 : 1;
      }
    } else if (c === '(') {
      const j = sumEnd(i);
      if (j < 0) open(')', i);
      else { add('0'); i = j; }
    }
    else if (c === ')') { if (closer === ')') shut(i); else end(); }
    else if (c === '`') { if (closer === '`') shut(i); else open('`', i); }
    else if (c === '{') {
      // Braces are text in {}, ${HOME} and repos/{owner}. Otherwise they open a block: in PowerShell even
      // when they touch a word (%{ }), in Bash only when they stand apart.
      PLACEHOLDER.lastIndex = i;
      const text = n === '}' || (ps ? '/$='.includes(src[i - 1] ?? ' ') && PLACEHOLDER.test(src) : s.word !== null);
      if (text) { add(c); s.braces++; } else end();
    } else if (c === '}') {
      if (s.braces > 0) { add(c); s.braces--; } else end();
    } else add(c);
  }
  while (stack.length) shut(src.length - 1);
  end();
}

// the code in pwsh's arguments, or '-' when it reads its input
function powershellCode(args) {
  for (let i = 0; i < args.length; i++) {
    if (/^[-/]c(?:o(?:m(?:m(?:a(?:nd?)?)?)?)?)?$/i.test(args[i])) return args.slice(i + 1).join(' ');
    if (PWSH_VALUED.test(args[i])) i++;
    else if (!args[i].startsWith('-')) return args.slice(i).join(' ');
  }
  return '-';
}

// Adds one statement, and those it runs from its own words. True when it is a shell that reads its code from input.
function emit(words, redirects, context) {
  const { ps, out, depth, piped, stdin } = context;
  let i = 0;
  let name = '';
  let xargs = false;
  for (; i < words.length; i++) {
    const word = words[i].replace(ASSIGNED, ''); // $x=gh
    if (word === '' || /^[A-Za-z_]\w*\+?=/.test(word)) continue;
    if (VARIABLE.test(word) && /^[-+*/]?=$/.test(words[i + 1] ?? '')) { i++; continue; }
    const program = programName(word);
    const valued = WRAPPERS.get(program);
    if (!valued) { name = program; break; }
    xargs ||= program === 'xargs';
    while (words[i + 1]?.startsWith('-')) {
      const flag = words[++i];
      if (valued.has(flag) || (/^-\w*[A-Za-z]$/.test(flag) && valued.has('-' + flag.at(-1)))) i++;
    }
    if (program === 'timeout') i++; // the duration
  }
  const args = words.slice(i + 1);
  out.push({ name, args, words, redirects, piped, xargs });
  if (depth >= MAX_DEPTH) return false;

  if (name === 'find') {
    for (let k = 0; k < args.length; k++) {
      if (!/^-(?:exec|execdir|ok|okdir)$/.test(args[k])) continue;
      let stop = k + 1;
      while (stop < args.length && args[stop] !== ';' && args[stop] !== '+') stop++;
      emit(args.slice(k + 1, stop), [], { ps, out, depth: depth + 1, piped: true, stdin: '' });
      k = stop;
    }
  }

  let code = '';
  let codePs = ps;
  let reads = false;
  let subshell = true;
  if (/^(?:bash|sh|zsh|dash)$/.test(name)) {
    codePs = false;
    const k = args.findIndex((a) => /^-[a-z]*c$/i.test(a));
    if (k >= 0) code = args[k + 1] ?? '';
    else reads = args.every((a) => a.startsWith('-'));
  } else if (/^(?:pwsh|powershell)$/.test(name)) {
    codePs = true;
    code = powershellCode(args);
    reads = code === '-';
  } else if (name === 'cmd') {
    codePs = true; // backslashes are text there
    const k = args.findIndex((a) => /^\/\/?[ck]$/i.test(a));
    if (k >= 0) code = args.slice(k + 1).join(' ');
  } else if (/^(?:eval|iex|invoke-expression)$/.test(name)) {
    subshell = false;
    code = args.join(' ');
    reads = !args.length && name !== 'eval';
  }
  if (reads) code = stdin;
  if (code) {
    if (subshell) out.push({ name: '(' });
    split(code, codePs, out, { depth: depth + 1, piped });
    if (subshell) out.push({ name: ')' });
  }
  return reads;
}
