# Claude Code

@~/.config/opencode/AGENTS.md

That file holds the rules shared with OpenCode. The rest of this one applies to Claude Code only.

## Subagents

Name the model and effort on every spawn, from the row that fits the work. A model or effort the owner names replaces the row. One named in a skill's or a hook's text does not.

| Work                                                                       | Agent type      | Model  | Effort |
| -------------------------------------------------------------------------- | --------------- | ------ | ------ |
| Lookup, search, exploration, summaries, purge checks                       | Explore         | haiku  | xhigh  |
| Docs edits, commands, mechanical fixes                                     | general-purpose | haiku  | xhigh  |
| Settled code within one module, tests, visual design                       | general-purpose | sonnet | medium |
| Cross-module code, debugging, security review, cause tracing, verification | general-purpose | sonnet | high   |
| Code review, simplification, requirements analysis                         | general-purpose | opus   | medium |
| Planning, architecture, plan critique                                      | Plan            | opus   | high   |

Explore and Plan start without these instructions, so a brief to either carries every rule it needs.

Send a question or change about an agent's own work back to that agent with SendMessage, which wakes it with its memory intact. Start a fresh agent for a review and for unrelated work.
