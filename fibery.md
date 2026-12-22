# Fibery tracker reference

Cached schema and calls for working issues in Fibery: finding existing ones, filing new ones, and reading or updating status, labels and records. Read this once when you touch the tracker, then call the tools directly. The calls below use OpenCode's form, `tools.fibery.X(args)` through `execute`; in Claude Code, call `mcp__fibery__X` with the same arguments, loading it with ToolSearch if it is deferred. It exists so you never re-discover the 139-tool Fibery MCP, re-read its schema, or test-call to learn argument shapes. Fibery is the tracker (see the Tracker rule in AGENTS.md); pull requests stay on GitHub.

## Taxonomy — space `Dev`

Hierarchy `Repo > Project > Issue`. An Issue requires `Dev/Project`; a Project requires `Dev/Repo`. Set relations by the target's `fibery/id` (a uuid), never by name.

- `Dev/Repo` — `Dev/Name` (title), `Dev/Description` (rich text), `Dev/GitHub` (url; populate with the remote URL when the repo has one), `Dev/Projects`.
- `Dev/Project` — `Dev/Name` (title), `Dev/Status` (single-select: Active, Canceled, Completed, Planned, Proposed), `Dev/Description`, `Dev/Repo` (required), `Dev/Issues`, `Dev/Blocked By` / `Dev/Blocking`. A Project is a topic inside one Repo, never named after its Repo; a Project holding only finished issues is named `<Repo> Archive` with Status Completed.
- `Dev/Issue` — `Dev/Name` (title), `Dev/Description` (rich text: the current body, rewritten in place; records go in comments), `Dev/Project` (required), `Dev/Labels` (multi-select), `Dev/Parent Issue` / `Dev/Sub-Issues`, `Dev/Blocked By` / `Dev/Blocking`, `workflow/state` (Todo, In Progress, In Review, Duplicate, Done, Canceled).

## Routing

- Repo work: the Repo whose `Dev/GitHub` remote or name matches, then a topic Project under it.
- Local PC and system changes (not a code repo): the `System Settings` Repo.
- Uncategorized work: the `Miscellaneous` Repo.
- Skills Repo topic Projects: Agent Workflow and Process, Software Development, Music, Media Libraries, Research and Lookup, OpenCode Memory And Process Prune, Repository Maintenance, Agent Runtime And Guards.

## Labels — `Dev/Labels` (multi-select)

Triage: needs-triage, needs-info, ready-for-agent, ready-for-human, wontfix. Category: bug, enhancement. Wayfinder roles: wayfinder:map, wayfinder:research, wayfinder:prototype, wayfinder:grilling, wayfinder:task. Harbor: harbor:accepted, harbor:need-decision, harbor:need-info, harbor:rejected, harbor:for-maintainer, harbor:needs-exploration, harbor:merge-ready, harbor:changes-requested.

## Operations

Every call takes `intent` (a short reason; refer to people by role). The first result returns a `conversation_id`; pass it unchanged on every later Fibery call in the conversation.

- **Find / read status.** `tools.fibery.query({ query: { "q/from": "Dev/Issue", "q/select": {...}, "q/where": [...], "q/limit": 100 }, intent })`, or keyword `tools.fibery.search({ query, database: "Dev/Issue", intent })`. Select `workflow/state` through its `enum/name` subfield to read status. Before filing, search for an existing issue so you reuse or update it instead of duplicating it.
- **File.** `tools.fibery.create_entities({ database: "Dev/Issue", entities: [{ "Dev/Name": "...", "Dev/Project": "<project uuid>", "Dev/Description": "...", "Dev/Labels": ["bug"], "workflow/state": "Todo" }], intent })`.
- **Update.** `tools.fibery.update_entities({ database: "Dev/Issue", entities: [{ "fibery/id": "<issue uuid>", "workflow/state": "Done", "Dev/Labels": { "add": ["ready-for-agent"], "remove": ["needs-triage"] } }], intent })`.
- **Record.** Progress goes in a comment, not the Description: `tools.fibery.add_comment({ database: "Dev/Issue", entityId: "<issue uuid>", content: "...", intent })`.
- **Link.** `tools.fibery.get_entity_links({ database: "Dev/Issue", entityPublicIds: ["42"], intent })`. **Batch:** `tools.fibery.execute_code({ code, intent })` for many operations in one call.
- **Re-read schema only if this file is stale.** `tools.fibery.get_spaces({ intent })`, then `tools.fibery.get_databases({ databases: ["Dev/Repo","Dev/Project","Dev/Issue"], forQuerying: true, intent })`.

## Gotchas — why a first test-call usually fails

- Reference fields (relations, single/multi-selects, `workflow/state`) need a primitive subfield in both `q/select` and `q/where`. Select `{"Project": ["Dev/Project","Dev/Name"]}`; filter `["=", ["workflow/state","enum/name"], "In Progress"]`. A bare reference path errors.
- Text fields use `q/contains?`, `q/equals-ignoring-case?`, `q/starts-with-ignoring-case?` — not `=` or `!=`.
- `q/order-by` wraps each field path in an array: `[[["Dev/Name"], "q/asc"]]`.
- Paginate on `hasNext`, not `result.length`; advance `q/offset` by the limit you requested.
- A non-primitive field (Description, relations, assignees) cannot be selected as a bare path; navigate to a primitive subfield or use a sub-query.

## Done

Every issue you touch ends in the intended state: filed under the right Project with a name, state and labels; found and its status reported; or updated with the change recorded as a comment. Report its public id and link.
