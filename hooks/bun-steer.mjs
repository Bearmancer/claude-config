#!/usr/bin/env node
// bun-steer: PreToolUse hook (Bash|PowerShell). Nudges npm/npx/pnpm/yarn toward bun. Never blocks, never sets permissionDecision.
import fs from 'node:fs';

const MSG = 'Owner rule: use bun, not npm/npx/pnpm/yarn (bun add, bunx, bun run, bun pm view). Switch to the bun equivalent for the next command.';
// command word: at the start or after ; & | ( $( or a newline; quoted text is blanked first so strings and paths do not match
const CMD_WORD = /(?:^|[;&|(\n]|\$\()\s*(?:npm|npx|pnpm|yarn)(?:\.cmd|\.exe)?(?=\s|$|[;&|)])/i;

try {
  const cmd = JSON.parse(fs.readFileSync(0, 'utf8'))?.tool_input?.command;
  if (typeof cmd === 'string' && CMD_WORD.test(cmd.replace(/"[^"]*"|'[^']*'/g, 'Q'))) {
    process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: MSG } }));
  }
} catch {}
