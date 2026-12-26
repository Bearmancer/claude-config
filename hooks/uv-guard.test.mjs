// Cases for uv-guard.mjs. hooks/pre-commit runs them; by hand: bun hooks/uv-guard.test.mjs
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { decide } from './uv-guard.mjs';

const allow = [
  'uv run app.py',
  'uv run --no-project "C:/skills/tool.py" skills a b',
  'uv run --python 3.13 app.py',
  'uv run app.py --with cheese', // the script's own flag
  'uv run -m pytest -w x',
  'uv run --frozen pytest',
  'uv --directory C:/x run app.py',
  'uv tool install ruff',
  'uv tool run ruff check',
  'uv tool list',
  'uv pip install --system requests',
  'uv pip install requests --system',
  'uv pip install --system --upgrade -r requirements.txt',
  'uv pip uninstall --system requests',
  'uv pip sync --system requirements.txt',
  'uv pip list',
  'uv pip show typer',
  'uv pip compile requirements.in',
  'uv --version',
  'uv --help',
  'uv pip install --help',
  'pip list',
  'python -m pip show requests',
  'python app.py install',
  'echo "uv sync"',
  "git commit -m 'uv add and pip install'",
  'rg "uv venv" docs',
  'ls uv',
  'uv run - --with x',
  'uv --python-preference only-system run app.py',
  'uv tool run ruff check --with x',
  'uv run python -m pytest',
  'uv run bash -c "ls"',
  'python -X utf8 app.py -m pip install x',
  'command -v uvx',
  'command -v uv python bun',
  'wsl pip install x',
  'uv pip install -r <(uv pip compile a.in) --system',
];

const deny = [
  'uv add requests',
  'uv sync',
  'uv sync --frozen',
  'uv venv',
  'uv init',
  'uv lock',
  'uv python install 3.13',
  'uv cache clean',
  'uv self update',
  'uv help',
  'uvx ruff',
  'uv -q sync',
  'uv --directory C:/x sync',
  'uv --project=C:/x add y',
  'C:/Users/x/.local/bin/uv.exe sync',
  'cd x && uv sync',
  'echo $(uv venv)',
  'bash -c "uv add x"',
  'uv pip install requests',
  'uv pip install --upgrade -r requirements.txt',
  'uv pip uninstall requests',
  'uv pip sync requirements.txt',
  'uv pip install --system --target C:/x requests',
  'uv pip install --system --prefix=C:/x requests',
  'uv pip install --system --python 3.12 requests',
  'uv pip install --system -p 3.12 requests',
  'uv pip install --system --no-system requests',
  'uv run --with typer app.py',
  'uv run --with=typer app.py',
  'uv run -w typer app.py',
  'uv run --no-project --with-requirements requirements.txt app.py',
  'uv run --python 3.13 --with typer app.py',
  'uv run --with-editable . app.py',
  'pip install requests',
  'pip3 install requests',
  'python -m pip install requests',
  'py -3.13 -m pip install requests',
  'uv run app.py; uv sync',
  'uv run pip install x',
  'uv run -- pip install x',
  'uv run -m pip install x',
  'uv run python -m pip install x',
  'uv run uv sync',
  'uv run -- uv add x',
  'uv run bash -c "pip install x"',
  'uv tool run pip install x',
  'uv tool run uv sync',
  'uv pip --cache-dir C:/x install r',
  'uv pip --color never install r',
  'pip --proxy http://p install x',
  'python -X utf8 -m pip install x',
  'python -W ignore -m pip install x',
  'python -Im pip install x',
  'python -mpip install x',
  'python -m uv sync',
  'python -m uv pip install x',
  'uv run -qw typer app.py',
  'uv pip install --system -Ut C:/x r',
  'uv pip install --system -Up3.12 r',
  'uv run --python-preference only-system --with typer app.py',
  'uv pip install -- --system r',
  'uvw sync',
];

let bad = 0;
let count = 0;
const fail = (m) => { bad++; console.log('FAIL ' + m); };
const run = (command, tool_name) => decide({ tool_name, tool_input: { command } });

for (const [want, list] of [['allow', allow], ['deny', deny]]) {
  for (const c of list) {
    for (const t of ['Bash', 'PowerShell', 'Monitor']) {
      count++;
      const got = run(c, t).decision;
      if (got !== want) fail(`want ${want} got ${got} (${t}): ${c}`);
    }
  }
}
count += 4;
if (run('grep -E "\\"a|uv sync" f', 'Monitor').decision !== 'allow') fail('Monitor: Bash quoting');
if (run('@{ uv = 1; pip = 2 }', 'PowerShell').decision !== 'allow') fail('PowerShell hashtable');
if (run('& "C:\\bin\\uv.exe" sync', 'PowerShell').decision !== 'deny') fail('PowerShell call operator');
if (run('uv sync', 'Read').decision !== 'allow') fail('a tool that runs no command');

// every form a message suggests is allowed
for (const c of deny) {
  const reason = run(c, 'Bash').reason ?? '';
  const forms = [...reason.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
  if (!forms.length) fail('message suggests nothing: ' + c);
  for (const form of forms) if (run(form, 'Bash').decision !== 'allow') fail(`suggested form is denied: ${form}`);
}

// the hook as Claude Code starts it
const hook = fileURLToPath(new URL('./uv-guard.mjs', import.meta.url));
const start = (input) => spawnSync(process.execPath, [hook], { input, encoding: 'utf8' }).stdout;
const call = (command) => JSON.stringify({ tool_name: 'Bash', tool_input: { command } });
const denied = (out) => out && JSON.parse(out).hookSpecificOutput.permissionDecision === 'deny';
count += 4;
if (!denied(start(call('uv sync')))) fail('process: uv sync');
if (start(call('uv run x.py')) !== '') fail('process: uv run');
if (!denied(start('{"command": "uv sync"'))) fail('process: unreadable input that names uv');
if (start('{"command": "ls"') !== '') fail('process: unreadable input without uv');

console.log(`uv-guard: ${count} checks, ${bad} failures`);
process.exit(bad ? 1 : 0);
