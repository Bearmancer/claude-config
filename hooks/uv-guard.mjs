// PreToolUse hook: of uv, only `uv run`, `uv pip` and `uv tool` may run, and Python packages go into the system
// Python that uv pins (%APPDATA%\uv\uv.toml) with `uv pip install --system`. So `uv run --with`, a --target or --python install, and plain pip are refused.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { statements } from './shell-statements.mjs';

const ALLOWED = new Set(['run', 'pip', 'tool']);
const DIALECTS = new Map([['Bash', [false]], ['PowerShell', [true]], ['Monitor', [false, true]]]); // true: PowerShell
const CHANGES = new Set(['install', 'uninstall', 'sync']);
const HELP = /^(?:-h|--help|-V|--version)$/;
// a short flag can follow others that take no value, as in -qw
const WITH = /^(?:-[qvnU]*w|--with(?:-editable|-requirements)?(?:=|$))/;
const ELSEWHERE = /^(?:-[qvnU]*[pt]|--(?:python|target|prefix)(?:=|$)|--no-system$)/;
// flags of uv, `uv run`, `uv tool run` and pip whose value is the next word
const VALUED = new Set(
  `--allow-insecure-host --cache-dir --color --config-file --directory --project --tls-ca-store
  -p --python --python-platform --python-preference --extra --no-extra --group --no-group --only-group
  --no-editable-package --env-file --package --from -w --with --with-editable --with-requirements
  --index --default-index -i --index-url --extra-index-url -f --find-links --index-strategy --keyring-provider
  -P --upgrade-package --upgrade-group --resolution --prerelease --prerelease-package --fork-strategy
  --exclude-newer --exclude-newer-package --no-sources-package --reinstall-package --link-mode
  -C --config-setting --config-settings --config-settings-package --no-build-isolation-package --no-build-package
  --no-binary-package --refresh-package --preview-features --max-recursion-depth
  --trusted-host --cert --client-cert --proxy --log --timeout --retries --exists-action --use-feature`.split(/\s+/),
);

const INSTALL = 'Install packages into the system Python with `uv pip install --system <package>`, and command-line tools with `uv tool install <package>`.';

const programName = (w) => w.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();

// splits words into the flags before the first plain word, that word, and the rest
function leading(args) {
  let i = 0;
  while (/^-./.test(args[i] ?? '') && args[i] !== '--') i += VALUED.has(args[i]) || /^-[qvnU]+w$/.test(args[i]) ? 2 : 1;
  const flags = args.slice(0, i);
  if (args[i] === '--') i++;
  return { flags, word: args[i], rest: args.slice(i + 1) };
}

function pipProblem(args, viaUv) {
  if (!CHANGES.has(leading(args).word) || args.some((a) => HELP.test(a))) return null;
  if (!viaUv) return `Plain pip is blocked. ${INSTALL}`;
  const end = args.indexOf('--');
  const flags = end < 0 ? args : args.slice(0, end);
  if (!flags.includes('--system')) return `This \`uv pip\` call lacks --system. ${INSTALL}`;
  if (flags.some((a) => ELSEWHERE.test(a))) return `This call installs outside the system Python. ${INSTALL}`;
  return null;
}

function uvProblem(args) {
  const { word, rest } = leading(args);
  if (word === undefined || /^[=,]$/.test(word)) return null; // uv --version; a PowerShell hashtable or list
  if (!ALLOWED.has(word)) return `uv ${word} is blocked: only \`uv run\`, \`uv pip\` and \`uv tool\` are allowed. ${INSTALL}`;
  if (word === 'pip') return pipProblem(rest, true);
  let inner = leading(rest);
  if (word === 'tool') {
    if (inner.word !== 'run') return null;
    inner = leading(inner.rest);
  } else if (inner.flags.some((f) => WITH.test(f))) {
    return `uv run --with builds a throwaway environment. ${INSTALL} Then use \`uv run <script>\`, which sees those packages.`;
  }
  return inner.word === undefined ? null : problem(programName(inner.word), inner.rest);
}

// what `python -m module` runs
function moduleOf(args) {
  for (let i = 0; i < args.length && args[i].startsWith('-'); i++) {
    if (/^-[XW]$/.test(args[i])) { i++; continue; }
    const m = /^-[bBdEiIOPqsSuvx]*m(.*)$/.exec(args[i]);
    if (m) return m[1] ? { module: m[1], rest: args.slice(i + 1) } : { module: args[i + 1], rest: args.slice(i + 2) };
  }
  return null;
}

function problem(name, args) {
  if (name === 'uvx') return 'uvx is blocked. Run a tool with `uv tool run <tool>`, or install it with `uv tool install <tool>`.';
  if (name === 'uv' || name === 'uvw') return uvProblem(args);
  if (/^pip[\d.]*$/.test(name)) return pipProblem(args, false);
  if (/^(?:python[\d.]*w?|py)$/.test(name)) {
    const found = moduleOf(args);
    return found && /^(?:pip|uv)$/.test(found.module) ? problem(found.module, found.rest) : null;
  }
  if (/^(?:bash|sh)$/.test(name)) { // reached only inside `uv run`; the parser opens the others
    const k = args.findIndex((a) => /^-[a-z]*c$/.test(a));
    return k < 0 ? null : commandProblem(args[k + 1] ?? '', false);
  }
  return null;
}

function commandProblem(command, ps) {
  for (const { name, args, words } of statements(command, ps)) {
    if (!args) continue;
    const before = words.slice(0, words.length - args.length);
    // `command -v uv` only looks it up, and wsl has a Python of its own
    if (before.some((w, i) => (w === 'command' && /^-[vV]$/.test(before[i + 1] ?? '')) || programName(w) === 'wsl')) continue;
    const reason = problem(name, args);
    if (reason) return reason;
  }
  return null;
}

export function decide(input) {
  const command = String(input?.tool_input?.command ?? '');
  // Monitor does not name its shell, and each shell misreads the other's quotes, so there both must object
  const reasons = (DIALECTS.get(input?.tool_name) ?? []).map((ps) => commandProblem(command, ps));
  return reasons.length && reasons.every(Boolean) ? { decision: 'deny', reason: reasons[0] } : { decision: 'allow' };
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
    // a command that names uv or pip is refused; anything else goes through
    if (/\b(?:uvx?|pip)\b/i.test(raw)) emitDeny(`uv-guard could not evaluate this call (${error.message}); refusing (fail closed).`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]).toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase()) main();
