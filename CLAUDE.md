# Claude Code additions

@~/.config/opencode/AGENTS.md

Shared rules live in that file, always; this one holds only what is specific to Claude Code. Put a new rule here only if OpenCode could not follow it.

## Hand work to subagents

The main session decides, checks and talks to the owner; subagents do the work that builds something. Hand over any step that produces code, or that needs more than one tool call whose output must be read. Keep for the main session: prose and config edits, one-off commands, and questions to the owner.

- Write each brief to stand alone, with the paths and facts the subagent needs. Explore and Plan agents start without these rules, so put any rule they must follow in the brief.
- Ask for a reply under 150 words: the conclusion, with paths and evidence, plus an "Open questions" list.
- Turn each open question into a question to the owner.
- Send a brief that writes a file to an agent that can write: executor, test-engineer, designer, writer or general-purpose.

## Choose a model

For work you hand over, use the cheapest model that fits the task. On every spawn, pass the model and effort its row gives.

| Task | Model | Effort |
|---|---|---|
| Lookup, search, exploration, summaries, docs edits, running commands, simple fixes | Haiku | xhigh |
| Code, tests, visual design | Sonnet | medium |
| Debugging | Sonnet | high |
| Review, architecture, module design, planning | pass none | high |

For the last row use `oh-my-claudecode:` code-reviewer, code-simplifier, critic, architect, planner or analyst: config sets their model. A model or effort the owner names replaces the table's; one named in a skill's text does not.

## End OMC modes

Once an OMC mode (autopilot, ralph, ultragoal, team) is verified or blocked, run `/oh-my-claudecode:cancel`. Until then its Stop hook keeps restarting the work.


<!-- OMC:IMPORT:START -->
@CLAUDE-omc.md
<!-- OMC:IMPORT:END -->
