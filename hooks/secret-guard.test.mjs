// Cases for secret-guard.mjs. hooks/pre-commit runs them; by hand: node hooks/secret-guard.test.mjs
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

console.log(`secret-guard: ${allow.length + deny.length} commands, ${bad} failures`);
process.exit(bad ? 1 : 0);
