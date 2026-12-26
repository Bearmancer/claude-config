# Claude Code additions

@~/.config/opencode/AGENTS.md

Shared rules live in that file. This one holds only what OpenCode could not follow.

## Workers

Pass the model and effort of the matching row on every spawn. A model or effort the owner names replaces the row; one named in a skill's or hook's text does not.

| Work | Worker | Model | Effort |
|---|---|---|---|
| Lookup, search, exploration, summaries, purge checks | Explore | haiku | xhigh |
| Docs edits, commands, mechanical fixes | general-purpose | haiku | xhigh |
| Settled code within one module, tests, visual design | general-purpose | sonnet | medium |
| Cross-module code, debugging, security review, cause tracing, verification | general-purpose | sonnet | high |
| Code review, simplification, requirements analysis | general-purpose | opus | medium |
| Planning, architecture, plan critique | Plan | opus | high |

Explore and Plan start without these rules.

Send a change or question about an agent's own work back to that agent with SendMessage, which wakes it with its memory intact. Start a fresh agent for reviews and unrelated work.
