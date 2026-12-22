# Claude Code additions

@~/.config/opencode/AGENTS.md

Shared rules live in that file. This one holds only what OpenCode could not follow.

## Workers

Pass the model and effort of the matching row on every spawn. A model or effort the owner names replaces the row; one named in a skill's or hook's text does not.

| Work | Worker | Model | Effort |
|---|---|---|---|
| Lookup, search, exploration, summaries, purge checks | Explore, document-specialist | haiku | xhigh |
| Docs edits, commands, mechanical fixes | writer, general-purpose | haiku | xhigh |
| Settled code within one module, tests, visual design | executor, test-engineer, designer | sonnet | medium |
| Cross-module code, debugging, security review, cause tracing, verification | executor, debugger, security-reviewer, tracer, verifier | sonnet | high |
| Code review, simplification, requirements analysis | code-reviewer, code-simplifier, analyst | opus | medium |
| Planning, architecture, plan critique | planner, architect, critic | opus | high |

All but Explore, Plan and general-purpose carry the prefix `oh-my-claudecode:`. Purge checks go to Explore. Explore and Plan start without these rules, so put any rule they must follow in the brief.

When an OMC mode is blocked by something outside your control, cancel it and report the blocker.
