#!/usr/bin/env node
// question-steer: Stop hook. Nudges prose questions and offers toward AskUserQuestion. Never blocks.
import fs from 'node:fs';

const MSG = 'Owner rule: every decision point goes through AskUserQuestion. If a decision is pending, ask it with the AskUserQuestion tool now (2-4 options, each with a short scenario and counterfactual); if none is pending, restate the result without the offer.';
const PHRASES = /want me to|should i|shall i|would you like|let me know|say if you|yours to decide/i;

try {
  const d = JSON.parse(fs.readFileSync(0, 'utf8'));
  if (d?.stop_hook_active !== true && typeof d?.last_assistant_message === 'string') {
    const text = d.last_assistant_message.replace(/```[\s\S]*?(?:```|$)/g, '');
    const tail = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(-2).join('\n');
    if (/\?[\s"')*_\]]*$/.test(tail) || PHRASES.test(tail)) {
      process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'Stop', additionalContext: MSG } }));
    }
  }
} catch {}
