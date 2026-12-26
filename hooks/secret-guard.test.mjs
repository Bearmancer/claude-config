// Cases for secret-guard.mjs. hooks/pre-commit runs them; by hand: bun hooks/secret-guard.test.mjs
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide } from './secret-guard.mjs';

const run = (c, t = 'PowerShell') => decide({ tool_name: t, tool_input: { command: c }, cwd: 'C:/x' });
const N = 'Get-ChildItem env: ';

const allow = [
  N + "| ? Name -match 'proxy' | % Name",
  N + "| Where-Object Name -like '*proxy*' | Select-Object -ExpandProperty Name",
  "gci env: | where { $_.Name -match '^HTTP_PROXY$|^HTTPS_PROXY$' } | % Name | sort",
  '(gci env: | ? Name -notmatch "proxy").Name',
  N + '| ? Name -eq PATH | % Name',
  N + '| Select-Object -ExpandProperty Name',
  '(gci env:).Name',
  'gci env: | % Name',
  '[Environment]::GetEnvironmentVariables().Keys',
];

const deny = [
  // a line break after a bare select ends the statement, which prints whole entries
  ...['\n', '\r\n', '\r'].flatMap((b) => ['', "| ? Name -match 'proxy' "].map((x) => N + x + '| select' + b + '-expandproperty name')),
  // the error for an invalid pattern can print the entry with its value
  ...['(', '*', '+', '?', 'a**', ')'].map((p) => N + "| ? Name -match '" + p + "' | % Name"),
  'gci env:',
  N + "| ? Name -match 'proxy'",
  N + "| ? Name -match 'proxy' | % Value",
  N + "| ? Value -match 'x' | % Name",
  N + "| ? Name -match 'x' | fl",
  "gci env: | ? Name\n-match 'x' | % Name",
  "gci env: | ?\nName -match 'x' | % Name",
  "gci env: | ? Name -match 'x\u2019; gci env: #' | % Name",
  "gci env: | ? Name -match 'x'; gci env: | % Name",
  'gci env: | ? Name -match "$(gci env: | out-host)" | % Name',
  'gci env: | ? Name -match (gci env: | oh) | % Name',
  "gci env: | ? { $_.Name -match 'x'; $_.Value | oh } | % Name",
  "gci env: | ? { ($_ | oh) -or $_.Name -match 'x' } | % Name",
  "gci env: | ? Name -match 'x' | tee f | % Name",
  "gci env: | ? Name -match 'x' | % Name; gci env:",
  "gci env: | ? Name -match 'x' -OutVariable v | % Name",
  // a names-only listing inside a larger command stays blocked on purpose
  "\"a\"; gci env: | ? Name -match 'proxy' | % Name",
  "gci env: | ? Name -match 'x' | % Name\ngci env:",
];

let bad = 0;
const fail = (m) => { bad++; console.log('FAIL ' + m); };

for (const [want, list] of [['allow', allow], ['deny', deny]]) {
  for (const c of list) {
    const got = run(c).decision === 'deny' ? 'deny' : 'allow';
    if (got !== want) fail(`want ${want} got ${got}: ${JSON.stringify(c)}`);
  }
}

// the message names the rule, and every form it suggests is allowed
const msg = run('gci env:').reason ?? '';
for (const w of ['its own command', "? Name -match 'proxy'", 'do not print secret values']) if (!msg.includes(w)) fail('message lacks: ' + w);
for (const m of msg.matchAll(/`([^`]+)`/g)) for (const t of ['Bash', 'PowerShell']) if (run(m[1], t).decision === 'deny') fail('suggested form is denied: ' + m[1]);

// bun reads bunfig.toml and .env from the folder a hook starts in, so settings.json passes flags that stop both
const settings = JSON.parse(fs.readFileSync(new URL('../settings.json', import.meta.url), 'utf8'));
const hooks = Object.values(settings.hooks).flat().flatMap((entry) => entry.hooks.map((h) => h.command));
const FLAGGED = /^bun --config="[^"]*\/\.claude\/hooks\/bunfig\.toml" --no-env-file "[^"]*\.mjs"$/;
for (const c of hooks) if (!FLAGGED.test(c)) fail('hook starts without the bun flags: ' + c);

const project = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-guard-'));
try {
  fs.writeFileSync(path.join(project, '.env'), 'SECRET_GUARD_DIR=/nowhere\n');
  fs.writeFileSync(path.join(project, 'bunfig.toml'), 'preload = ["./missing.js"]\n');
  const config = fileURLToPath(new URL('./bunfig.toml', import.meta.url));
  const guard = fileURLToPath(new URL('./secret-guard.mjs', import.meta.url));
  const input = JSON.stringify({ tool_name: 'Read', tool_input: { file_path: '~/.secrets/a.env' } });
  const env = { ...process.env };
  delete env.SECRET_GUARD_DIR;
  const got = spawnSync(process.execPath, ['--config=' + config, '--no-env-file', guard], { cwd: project, env, input, encoding: 'utf8' });
  if (!got.stdout.includes('"deny"')) fail('a project folder changed the verdict: ' + (got.stderr || got.stdout).slice(0, 200));
} finally {
  fs.rmSync(project, { recursive: true, force: true });
}

console.log(`secret-guard: ${allow.length + deny.length} commands, ${bad} failures`);
process.exit(bad ? 1 : 0);
