# Claude Code additions

@~/.config/opencode/AGENTS.md

That file holds the rules for every harness; this one adds only what Claude Code alone does: handing work to subagents.

## Hand work to subagents

The main session decides, checks and talks to the owner; subagents do the work that builds something. Hand over any step that produces code, or that needs more than one tool call whose output must be read. Keep for the main session: prose and config edits, one-off commands, and questions to the owner.

- Write each brief to stand alone, with the paths and facts the subagent needs.
- Ask for a reply under 150 words: the conclusion, with paths and evidence, plus an "Open questions" list.
- Turn each open question into a question to the owner.
- Send a brief that writes a file to a general-purpose agent; Explore agents are read-only.

## Choose a model

Use only Haiku and Sonnet, the cheapest that fits the task.

| Task | Model | Effort |
|---|---|---|
| Lookup, search, exploration, summaries, docs edits, running commands, simple fixes | Haiku | xhigh |
| Code, tests, design | Sonnet | medium |
| Review, architecture, planning, debugging | Sonnet | high |
