#!/bin/sh
jq -c 'select(.stop_hook_active != true and (.last_assistant_message // "" | test("\\?\\s*$|want me to|should i|shall i|would you like|let me know"; "i")))
  | {hookSpecificOutput: {hookEventName: "Stop", additionalContext: "Ask any pending decision with the AskUserQuestion tool."}}'
