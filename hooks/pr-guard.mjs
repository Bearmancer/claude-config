#!/usr/bin/env node
// pr-guard: PreToolUse hook that keeps main and master for pull requests. Claude Code runs it as a hook; OpenCode's
// pr-guard plugin imports decide().
//
// Denied while a repo is on main or master: editing its files, by tool or by shell, and git commands that commit there.
// Denied from any branch: git push to main or master. Merging a pull request with gh and pulling stay allowed.
//
// Left alone: ~/.claude itself, which Claude Code reads live; a repo whose remote has no such branch yet, since nothing
// can be merged into it; files git ignores and untracked files that are deleted, which no pull request could carry.
//
// KNOWN LIMITS (it prevents accidents, it is not a security boundary):
//  - interpreter code, scripts, formatters and package managers that write files.
//  - paths and folders held in variables or read from a list, brace expansion, git aliases, writers not listed here.
//  - commands that move local main without committing (rebase, reset, pull of another branch, branch -f, update-ref) or
//    check out single files: pushing main stays blocked.
//  - commits made through the GitHub API, and a push whose target comes from git config.
//  - a branch switch earlier in the same command counts as done, even if it fails when it runs.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { statements } from './shell-statements.mjs';

const PROTECTED = /^(?:main|master)$/;
const EDIT_TOOLS = new Set(['Edit', 'Write', 'MultiEdit', 'NotebookEdit']);

const DELETERS = /^(?:rm|rmdir|rd|del|erase|ri|remove-item|unlink)$/;
const MOVERS = /^(?:mv|move|move-item|mi)$/;
const RENAMERS = /^(?:ren|rni|rename|rename-item)$/;
const WRITERS = /^(?:tee|tee-object|truncate|touch|new-item|ni)$/;
const COPIERS = /^(?:cp|copy|copy-item|cpi|ln|install)$/;
const CONTENT_WRITERS = /^(?:set-content|sc|add-content|ac|out-file|clear-content|clc)$/;
const IN_PLACE = { sed: /^-[A-Za-z]*i|^--in-place/, perl: /^-[pnlaws0-7]*i/ };
const CHANGE_DIR = /^(?:cd|chdir|pushd|set-location|sl|push-location)$/;
// programs that list files, for what a writer takes from a pipe or from find -exec
const LISTERS = /^(?:find|ls|dir|gci|get-childitem|grep|rg|echo|printf|git)$/;
// flags whose value is not a path that gets written: PowerShell's, and those of single programs
const NOT_A_PATH = /^-(?:ea|wa|erroraction|warningaction|encoding|filter|include|exclude|value|itemtype|type|target|width|variable|newname|name)$/i;
const VALUED = {
  truncate: /^(?:-s|-r|--size|--reference)$/,
  touch: /^(?:-d|-t|-r|--date|--reference)$/,
  install: /^(?:-m|-o|-g|-S|--mode|--owner|--group|--suffix)$/,
  cp: /^(?:-S|--suffix)$/,
  ln: /^(?:-S|--suffix)$/,
};
const PATH_FLAG = /^-(?:path|literalpath|filepath|destination|t|-target-directory)$/i;

const allow = () => ({ decision: 'allow' });
const deny = (what, root, branch) => ({
  decision: 'deny',
  reason:
    `pr-guard: ${what} is blocked, because changes reach ${branch} of ${root} only through a pull request. ` +
    'Work on a branch: "git switch -c <name>" carries uncommitted changes along, and "git worktree add <folder> -b <name>" leaves this checkout alone. ' +
    'Then commit, push the branch and open a pull request with gh pr create.',
});

// ---------- repos ----------

const fold = (p) => (process.platform === 'win32' ? p.toLowerCase() : p);
const within = (p, dir) => fold(p) === fold(dir) || fold(p).startsWith(fold(dir) + path.sep);
const isFile = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } };
const read = (file) => { try { return fs.readFileSync(file, 'utf8'); } catch { return ''; } };
// without GIT_DIR and the like, which would point git at another repo than the one asked about
const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')));
const runGit = (dir, args, input) =>
  spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8', env, input, timeout: 4000, windowsHide: true, maxBuffer: 1 << 26 });

// ~ and Git Bash's /c/ spelled out
const native = (p) =>
  String(p)
    .replace(/^~(?=$|[\\/])/, () => os.homedir())
    .replace(/^\/(?:mnt\/|cygdrive\/)?([a-z])(?=\/|$)/i, process.platform === 'win32' ? '$1:/' : '$&');

// a path from command text, or null when it cannot be known: base is null after a cd to an unknown folder
function resolveIn(base, p) {
  const s = native(
    String(p)
      .replace(/\$\{?(?:env:)?(?:userprofile|home)\b\}?|%userprofile%/gi, () => os.homedir())
      .replace(/^\$(?:PWD\b|\{PWD\})/i, () => base ?? '$PWD'),
  );
  if (/\$[\w({]|%\w+%|`/.test(s) || (!base && !path.isAbsolute(s))) return null;
  return path.resolve(base ?? '/', s);
}

// Answers what branch a path's repo is on. One is made per tool call, so each folder is looked up once,
// and the branches and worktrees that the command itself makes are known to the statements after them.
function repos() {
  const roots = new Map();
  const switched = new Map(); // folded root to { now, before }
  const made = []; // folders of new worktrees and repos

  function find(dir) {
    if (roots.has(dir)) return roots.get(dir);
    const dot = path.join(dir, '.git');
    let found = null;
    if (fs.existsSync(dot)) {
      const link = fs.statSync(dot).isFile() && read(dot).match(/^gitdir: *(.+?)\s*$/m);
      const gitDir = link ? path.resolve(dir, link[1]) : dot;
      const common = read(path.join(gitDir, 'commondir')).trim();
      found = { root: dir, gitDir, common: common ? path.resolve(gitDir, common) : gitDir };
    } else if (path.dirname(dir) !== dir) found = find(path.dirname(dir));
    roots.set(dir, found);
    return found;
  }
  const at = (p) => {
    const repo = made.some((dir) => within(p, dir)) ? null : find(p);
    return repo && fold(repo.root) !== fold(path.join(os.homedir(), '.claude')) ? repo : null;
  };
  // git's newer reftable format keeps no branch names in plain files
  const inTable = (repo) => (repo.table ??= fs.existsSync(path.join(repo.common, 'reftable')));
  const packed = (repo) => (repo.packed ??= read(path.join(repo.common, 'packed-refs')).split('\n').map((l) => l.trim().split(' ')[1] ?? ''));
  const onDisk = (repo) => (repo.head ??=
    (inTable(repo)
      ? runGit(repo.root, ['symbolic-ref', '--short', '-q', 'HEAD']).stdout?.trim()
      : read(path.join(repo.gitDir, 'HEAD')).match(/^ref: refs\/heads\/(.+?)\s*$/)?.[1]) ?? '');
  const branch = (repo) => {
    const known = switched.get(fold(repo.root));
    return known ? known.now : onDisk(repo);
  };
  // the branch that "git switch -" goes to
  const previous = (repo) =>
    switched.get(fold(repo.root))?.before ??
    read(path.join(repo.gitDir, 'logs', 'HEAD')).match(/.*checkout: moving from (\S+) to /gs)?.at(-1).match(/moving from (\S+) to $/)?.[1];
  // whether a remote has the branch
  const remote = (repo, name) => ((repo.remotes ??= {})[name] ??= lookUp(repo, name));
  const lookUp = (repo, name) => {
    if (inTable(repo)) return !!runGit(repo.root, ['for-each-ref', `refs/remotes/*/${name}`]).stdout;
    const remotes = path.join(repo.common, 'refs', 'remotes');
    let names = [];
    try { names = fs.readdirSync(remotes); } catch {}
    return names.some((r) => fs.existsSync(path.join(remotes, r, name))) ||
      packed(repo).some((ref) => ref.startsWith('refs/remotes/') && ref.split('/').slice(3).join('/') === name);
  };
  const local = (repo, name) =>
    inTable(repo)
      ? runGit(repo.root, ['show-ref', '-q', '--verify', `refs/heads/${name}`]).status === 0
      : isFile(path.join(repo.common, 'refs', 'heads', name)) || packed(repo).includes(`refs/heads/${name}`);
  return {
    at,
    branch,
    previous,
    root: (p) => find(p)?.root ?? null,
    // main or master, once a remote has it
    guarded: (repo, name) => PROTECTED.test(name ?? '') && remote(repo, name),
    // git checkout takes a file too, which leaves the branch as it is; what is neither may be a branch still to be fetched
    isFile: (repo, dir, name) =>
      !local(repo, name) && (fs.existsSync(path.resolve(dir, name)) || !!runGit(dir, ['ls-files', '--', name]).stdout),
    switchTo: (repo, name) => switched.set(fold(repo.root), { now: name, before: branch(repo) }),
    addTree: (dir) => made.push(dir),
  };
}

// ---------- paths ----------

// Collects the writes that fall on a guarded branch, then asks git once per repo which of them a pull request could carry:
// not what git ignores, and of deleted files only those it tracks.
function collector(state) {
  const groups = new Map();
  const add = (p, kind, spec) => {
    const repo = p && state.at(p);
    if (!repo || within(p, repo.gitDir) || within(p, repo.common)) return;
    const branch = state.branch(repo);
    if (!state.guarded(repo, branch)) return;
    const key = fold(repo.root);
    if (!groups.has(key)) groups.set(key, { repo, branch, write: new Set(), tracked: new Set() });
    groups.get(key)[kind].add(spec ?? p.replace(/\\/g, '/'));
  };
  return {
    write: (p) => add(p, 'write'),
    // also a glob pathspec, which touches only what git tracks
    tracked: (p, spec) =>
      add(p, 'tracked', spec ?? (p && (/[*?[]/.test(p) && !fs.existsSync(p) ? ':(glob)' : ':(literal)') + p.replace(/\\/g, '/'))),
    verdict() {
      for (const { repo, branch, write, tracked } of groups.values()) {
        if (write.size) {
          const paths = [...write];
          const ignored = new Set((runGit(repo.root, ['check-ignore', '-z', '--stdin'], paths.join('\0')).stdout ?? '').split('\0'));
          const hit = paths.find((p) => !ignored.has(p));
          if (hit) return deny(`Changing ${hit}`, repo.root, branch);
        }
        // in parts, since Windows limits the length of a command line
        const paths = [...tracked];
        while (paths.length) {
          const part = [];
          for (let size = 0; paths.length && (!part.length || size + paths[0].length < 20_000); ) {
            size += paths[0].length + 3;
            part.push(paths.shift());
          }
          const listed = runGit(repo.root, ['ls-files', '-z', '--', ...part]);
          if (listed.status !== 0 || listed.stdout) return deny(`Changing ${listed.stdout?.split('\0')[0] || part[0]}`, repo.root, branch);
        }
      }
      return null;
    },
  };
}

// ---------- shell ----------

// the paths a statement writes, and those it deletes or moves away
function written(name, args, ps) {
  const plain = [];
  const none = { write: [], tracked: [] };
  const inPlace = Object.hasOwn(IN_PLACE, name);
  if (inPlace && !args.some((a) => IN_PLACE[name].test(a))) return none;
  let destination;
  let subject;
  let newName;
  let folder = false;
  let script = false; // given by a flag
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (inPlace && (/^(?:-e|-f|--expression|--file)$/.test(a) || (name === 'perl' && /^-[pnlaws0-7i]*e$/.test(a)))) { script = true; i++; }
    else if (inPlace && /^(?:--(?:expression|file)=|-[ef]).+$/s.test(a)) script = true;
    else if (Object.hasOwn(VALUED, name) && VALUED[name].test(a)) i++;
    else if (NOT_A_PATH.test(a)) {
      const value = args[++i] ?? '';
      if (/^-(?:newname|name)$/i.test(a)) newName = value;
      if (/^-(?:itemtype|type)$/i.test(a)) folder = /^dir/i.test(value);
    } else if (PATH_FLAG.test(a) && args[i + 1] !== undefined) {
      const value = args[++i];
      if (/^-(?:destination|t|-target-directory)$/i.test(a)) destination = value;
      else if (CONTENT_WRITERS.test(name)) subject = value;
      else plain.push(...(ps ? value.split(',') : [value]));
    } else if (!a.startsWith('-')) plain.push(...(ps ? a.split(',') : [a]));
  }
  if (DELETERS.test(name)) return { write: [], tracked: plain };
  if (RENAMERS.test(name)) return { write: plain[0] && (newName ?? plain[1]) ? [path.join(path.dirname(plain[0]), newName ?? plain[1])] : [], tracked: plain.slice(0, 1) };
  if (MOVERS.test(name)) {
    // a file from elsewhere that lands here is new; one that only leaves counts if git tracks it
    destination ??= plain.length > 1 ? plain.pop() : undefined;
    return { write: [destination], tracked: plain };
  }
  if (name === 'ln' && plain.length === 1 && !destination) return { write: [path.basename(plain[0])], tracked: [] };
  if (COPIERS.test(name)) return { write: [destination ?? (plain.length > 1 ? plain.at(-1) : undefined)], tracked: [] };
  if (CONTENT_WRITERS.test(name)) return { write: [subject ?? plain[0]], tracked: [] };
  if (WRITERS.test(name)) return folder ? none : { write: newName ? [path.join(plain[0] ?? '.', newName)] : plain, tracked: [] };
  if (inPlace) return { write: script ? plain : plain.slice(1), tracked: [] };
  return none;
}

// What a listing program names, as pathspecs of the files git tracks there. Null when it cannot be known, or when it
// only filters what the pipeline already lists.
function listed(name, args, cwd, piped) {
  if (!LISTERS.test(name) || (name !== 'find' && args.includes('{}'))) return null;
  const under = (root, pattern, magic = 'glob') => {
    const p = resolveIn(cwd, root);
    if (!p) return [];
    if (!pattern) return [p];
    const base = p.replace(/\\/g, '/');
    return [`:(${magic})${base}/**/${pattern}`, `:(${magic})${base}/**/${pattern}/**`].map((spec) => ({ folder: p, spec }));
  };
  if (name === 'find') {
    const k = args.findIndex((a) => /^[-(!]/.test(a));
    const roots = args.slice(0, k < 0 ? args.length : k);
    // an empty folder holds nothing git tracks
    if (args.includes('-empty') && args[args.indexOf('-type') + 1] === 'd') return [];
    // the names narrow the search, unless one is negated or an alternative has no name
    const names = args.flatMap((a, i) => (/^-i?name$/.test(a) ? [i] : []));
    const ors = args.filter((a) => /^-or?$/.test(a)).length;
    const narrow = names.length && !names.some((i) => /^(?:!|-not)$/.test(args[i - 1] ?? '')) && (!ors || ors === names.length - 1);
    return (roots.length ? roots : ['.']).flatMap((r) =>
      narrow ? names.flatMap((i) => under(r, args[i + 1], args[i] === '-iname' ? 'glob,icase' : 'glob')) : under(r));
  }
  if (name === 'git') {
    if (args.includes('ls-files')) return args.some((a) => /^(?:--others|-o)$/.test(a)) ? [] : under('.');
    return args.includes('grep') || (args.includes('diff') && args.includes('--name-only')) ? under('.') : null;
  }
  const greps = name === 'grep' || name === 'rg';
  const plain = [];
  let filter;
  let patterned = greps && args.includes('--files');
  for (let i = 0; i < args.length; i++) {
    if (/^-(?:filter|include)$/i.test(args[i])) filter = args[++i];
    else if (greps && /^(?:-[tTgeABCmf]|--type|--glob|--regexp|--file)$/.test(args[i])) patterned ||= /^(?:-[ef]|--regexp|--file)$/.test(args[i++]);
    else if (!greps && NOT_A_PATH.test(args[i])) i++;
    else if (!args[i].startsWith('-')) plain.push(args[i]);
  }
  if (name === 'echo' || name === 'printf') return plain.flatMap((p) => under(p));
  if (greps && !patterned) plain.shift();
  if (greps && piped && !plain.length) return null;
  return (plain.length ? plain : ['.']).flatMap((p) => under(p, filter));
}

const PUSH_VALUED = /^(?:-o|--push-option|--receive-pack|--exec|--repo)$/;

function pushes(state, repo, args) {
  if (args.some((a) => a === '-n' || a === '--dry-run')) return null;
  const current = state.branch(repo);
  const operands = [];
  for (let i = 0; i < args.length; i++) {
    if (PUSH_VALUED.test(args[i])) i++;
    else if (!args[i].startsWith('-')) operands.push(args[i]);
  }
  const every = ['main', 'master'];
  let targets = operands.slice(1).flatMap((spec) => {
    const to = spec.replace(/^\+/, '').split(':').at(-1).replace(/^(?:refs\/)?heads\//, '');
    if (to === '' || to === '*') return every; // ":" pushes every branch both sides have
    return to === 'HEAD' || to === '@' ? current : to;
  });
  if (args.some((a) => /^--(?:all|branches|mirror)$/.test(a))) targets = every;
  else if (!targets.length && !args.includes('--tags')) targets = [current];
  const hit = targets.find((t) => state.guarded(repo, t));
  return hit ? deny(`Pushing to ${hit}`, repo.root, hit) : null;
}

// the plain arguments, without the values of the flags named
const operandsOf = (args, valued) => args.filter((a, i) => !a.startsWith('-') && !valued.test(args[i - 1] ?? ''));

function gitVerdict(state, args, start) {
  let dir = start;
  let i = 0;
  while (args[i]?.startsWith('-')) {
    const option = args[i++];
    if (option === '-C' || option === '--work-tree') dir = resolveIn(dir, args[i++] ?? '.');
    else if (option.startsWith('--work-tree=')) dir = resolveIn(dir, option.slice(12));
    else if (option === '--git-dir') dir = resolveIn(dir, (args[i++] ?? '.').replace(/[\\/]\.git[\\/]?$/, ''));
    else if (option.startsWith('--git-dir=')) dir = resolveIn(dir, option.slice(10).replace(/[\\/]\.git[\\/]?$/, ''));
    else if (/^(?:-c|--namespace)$/.test(option)) i++;
  }
  if (!dir) return null;
  const command = args[i];
  const rest = args.slice(i + 1);
  const has = (...flags) => rest.some((a) => flags.includes(a));

  if (command === 'init' || command === 'clone') {
    const operands = operandsOf(rest, /^(?:-b|-o|-c|-j|-u|--branch|--depth|--origin|--initial-branch|--template|--reference|--object-format|--ref-format)$/);
    const name = command === 'init' ? operands[0] ?? '.' : operands[1] ?? operands[0]?.split(/[\\/:]/).filter(Boolean).pop()?.replace(/\.git$/, '');
    const to = name && resolveIn(dir, name);
    if (to && !fs.existsSync(path.join(to, '.git'))) state.addTree(to);
    return null;
  }
  const repo = state.at(dir);
  if (!repo) return null;

  if (command === 'worktree') {
    const operands = operandsOf(rest.slice(1), /^(?:-b|-B|--reason)$/);
    const to = rest[0] === 'add' && operands[0] && resolveIn(dir, operands[0]);
    if (to && (has('-b', '-B', '--detach', '-d') || !PROTECTED.test(operands[1] ?? ''))) state.addTree(to);
    return null;
  }
  if (command === 'switch' || command === 'checkout') {
    const k = rest.findIndex((a) => /^(?:-[cCbB].*|--create|--force-create|--orphan)$/.test(a));
    const plain = rest.filter((a) => a === '-' || !a.startsWith('-'));
    if (k >= 0) {
      const name = /^-[cCbB]./.test(rest[k]) ? rest[k].slice(2) : rest[k + 1];
      if (name) state.switchTo(repo, name);
    } else if (has('--detach', '-d')) state.switchTo(repo, 'HEAD');
    else if (plain.length === 1 && !has('--')) {
      const name = plain[0] === '-' ? state.previous(repo) : plain[0];
      if (!name) return null;
      if (has('--track', '-t')) state.switchTo(repo, name.split('/').slice(1).join('/'));
      else if (command === 'switch' || plain[0] === '-' || !state.isFile(repo, dir, name)) state.switchTo(repo, name);
    }
    return null;
  }
  if (command === 'branch' && has('-m', '-M', '--move')) {
    const names = rest.filter((a) => !a.startsWith('-'));
    if (names.length && (names.length === 1 || names[0] === state.branch(repo))) state.switchTo(repo, names.at(-1));
    return null;
  }
  if (command === 'stash' && rest[0] === 'branch' && rest[1]) {
    state.switchTo(repo, rest[1]);
    return null;
  }
  const message = /^(?:-m|-F|-s|-X|--message|--file|--strategy|--strategy-option|--into-name)$/;
  if (rest.some((a, k) => /^(?:--help|-h)$/.test(a) && !message.test(rest[k - 1] ?? ''))) return null;
  if (command === 'push') return pushes(state, repo, rest);

  const commits =
    command === 'commit' ? !has('--dry-run') :
    /^(?:rm|mv)$/.test(command) ? !has('--dry-run', '-n') :
    /^(?:cherry-pick|revert|am)$/.test(command) ? !has('--abort', '--quit', '--skip') && !rest.some((a) => a.startsWith('--show-current-patch')) :
    // merging what the remote already has is what git pull does
    command === 'merge' ? !has('--ff-only', '--abort', '--quit') && !/^(?:origin\/(?:main|master)|@\{u(?:pstream)?\})$/.test(operandsOf(rest, message).join(' ')) :
    command === 'apply' && (has('--apply') || !has('--check', '--stat', '--numstat', '--summary'));
  const branch = state.branch(repo);
  return commits && state.guarded(repo, branch) ? deny(`git ${command} on ${branch}`, repo.root, branch) : null;
}

const TOP = '$(git rev-parse --show-toplevel)';

function shellVerdict(command, ps, start) {
  const state = repos();
  const files = collector(state);
  const scopes = [];
  let here = { cwd: start, previous: start, folders: null }; // folders: what pushd saved
  let source = null; // what the pipeline so far lists
  for (const { name, args, redirects, piped, xargs } of statements(command, ps)) {
    const { cwd } = here;
    if (name === '(') { scopes.push({ here, source }); continue; }
    if (name === ')') { ({ here, source } = scopes.pop()); continue; }
    if (!piped) source = null;

    if (name === 'popd' || name === 'pop-location') {
      if (here.folders) here = { cwd: here.folders.folder, previous: cwd, folders: here.folders.up };
      continue;
    }
    if (CHANGE_DIR.test(name)) {
      const to = args.find((a) => a === '-' || !/^(?:-|\/d$)/i.test(a)) ?? '~';
      const next = to === '-' ? here.previous :
        to.startsWith(TOP) ? cwd && state.root(cwd) && resolveIn(state.root(cwd), '.' + to.slice(TOP.length)) :
        resolveIn(cwd, to);
      const folders = /^push/.test(name) ? { folder: cwd, up: here.folders } : here.folders;
      here = { cwd: next, previous: cwd, folders };
      continue;
    }
    if (name === 'git') {
      const verdict = gitVerdict(state, args, cwd);
      if (verdict) return verdict;
    }
    if (name === 'gh' && args[0] === 'pr' && /^(?:checkout|co)$/.test(args[1] ?? '')) {
      const repo = cwd && state.at(cwd);
      if (repo) state.switchTo(repo, 'the pull request');
    }

    for (const r of redirects) if (!/^(?:\$null|nul|\/dev\/\w+)$/i.test(r)) files.write(resolveIn(cwd, r));
    const { write, tracked } = written(name, args, ps);
    for (const p of write) if (p && p !== '{}') files.write(resolveIn(cwd, p));
    // a glob also takes the folders it matches, unless rm is told to leave them
    const whole = !DELETERS.test(name) || args.some((a) => /^(?:-\w*r\w*|--recursive)$/i.test(a));
    for (const p of tracked) {
      if (!p || p === '{}') continue;
      const at = resolveIn(cwd, p);
      files.tracked(at);
      if (at && whole && /[*?[]/.test(p)) files.tracked(path.join(at, '**'));
    }

    const list = listed(name, args, cwd, piped || xargs);
    if (list) source = list;
    const inPlace = Object.hasOwn(IN_PLACE, name) && args.some((a) => IN_PLACE[name].test(a));
    const takes = DELETERS.test(name) || MOVERS.test(name) || inPlace;
    const fed = takes && (xargs || args.includes('{}') || (piped && !(inPlace ? write : tracked).length));
    if (source && (fed || (name === 'find' && args.includes('-delete')))) for (const s of source) files.tracked(s.folder ?? s, s.spec);
  }
  return files.verdict();
}

// Monitor runs a shell command too, and does not say in which shell. true stands for PowerShell.
function dialectsOf(tool, command) {
  if (tool === 'Bash') return [false];
  if (tool === 'PowerShell') return [true];
  // each shell misreads the other's quotes and paths, so the text decides: C:\x, $env:X or a cmdlet is PowerShell
  if (tool === 'Monitor') return [/(?:^|[\s=])[A-Za-z]:\\|\$env:|\b(?:Get|Set|Add|New|Remove|Copy|Move|Rename|Out|Start|Test|Where|ForEach|Select)-[A-Z]\w+/.test(command)];
  return [];
}

// ---------- the hook ----------

export function decide(input) {
  const tool = input?.tool_name ?? '';
  const ti = input?.tool_input ?? {};
  const cwd = path.resolve(native(input?.cwd || '.'));
  const editing = EDIT_TOOLS.has(tool) ? ti.file_path ?? ti.notebook_path :
    // it rewrites files only with dryRun off, under its path or else the whole folder
    tool.endsWith('ast_grep_replace') && String(ti.dryRun) === 'false' ? ti.path || '.' : null;
  if (editing) {
    const files = collector(repos());
    files.write(path.resolve(cwd, native(editing)));
    return files.verdict() ?? allow();
  }
  const command = String(ti.command ?? '');
  for (const ps of command ? dialectsOf(tool, command) : []) {
    const verdict = shellVerdict(command, ps, cwd);
    if (verdict) return verdict;
  }
  return allow();
}

function emitDeny(reason) {
  process.stdout.write(
    JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } }),
  );
}

function main() {
  let raw = '';
  try {
    raw = fs.readFileSync(0, 'utf8');
    const d = decide(JSON.parse(raw));
    if (d.decision === 'deny') emitDeny(d.reason);
  } catch (error) {
    // an edit, or a command that names a guarded git step, is refused; anything else goes through
    if (/"tool_name"\s*:\s*"(?:Edit|Write|MultiEdit|NotebookEdit)"|\bgit\b[\s\S]*\b(?:commit|push|merge)\b/i.test(raw)) {
      emitDeny(`pr-guard could not evaluate this call (${error.message}); refusing (fail closed).`);
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]).toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase()) main();
