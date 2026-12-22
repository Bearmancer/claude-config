#!/usr/bin/env node
// purge-session: SessionEnd hook. Deletes leftover backup/tmp files in the top level of the Claude config dir. Silent, never fails.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir = process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
const JUNK = /^(?:.*\.backup\..+|.*\.tmp\..+|\.omc-write-probe)$/;

try {
  for (const name of fs.readdirSync(dir)) {
    try {
      const p = path.join(dir, name);
      if (JUNK.test(name) && fs.lstatSync(p).isFile()) fs.unlinkSync(p);
    } catch {}
  }
} catch {}
process.exit(0);
