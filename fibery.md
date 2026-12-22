# Fibery tracker reference

Space `Dev`: Repo > Project > Issue. The calls below are complete, so make them directly. Repos, projects and issues change: read them live every time.

## Load

Claude Code, one ToolSearch call: `select:mcp__fibery__execute_code,mcp__fibery__query,mcp__fibery__search,mcp__fibery__create_entities,mcp__fibery__update_entities,mcp__fibery__add_comment`

OpenCode: the same names and arguments as `tools.fibery.<name>` through `execute`.

Every direct call takes `intent` (a short reason; refer to people by role). Pass back the `conversation_id` the first result returns.

## File an issue

Run this through `execute_code`, as `{"code": "...", "intent": "..."}`. It resolves the repo, looks for similar issues and files the issue in one call. Fill in the first six lines; REMOTE is the output of `git remote get-url origin`, or "" for work outside a code repo.

```javascript
const REMOTE = "";
const REPO = "repo name, used when REMOTE matches nothing";
const PROJECT = "exact Project name, or a guess";
const KEYWORDS = "two or three distinctive words";
const DISTINCT = false; // true once you have read the similar issues and none fits
const ISSUE = { "Dev/Name": "...", "Dev/Description": "markdown", "Dev/Labels": ["bug"], "workflow/state": "Todo" };

const slug = (u) => (u || "").trim().toLowerCase().replace(/^.*github\.com[/:]/, "").replace(/\/+$/, "").replace(/\.git$/, "");
const same = (a, b) => (a || "").trim().toLowerCase() === (b || "").trim().toLowerCase();
const repos = (await query({ query: { "q/from": "Dev/Repo", "q/select": { id: "fibery/id", name: "Dev/Name", github: "Dev/GitHub", projects: { "q/from": "Dev/Projects", "q/select": { id: "fibery/id", name: "Dev/Name", status: ["Dev/Status", "enum/name"] }, "q/limit": 100 } }, "q/limit": 200 } })).result;
let hits = REMOTE ? repos.filter((r) => r.github && slug(r.github) === slug(REMOTE)) : [];
if (!hits.length) hits = repos.filter((r) => same(r.name, REPO));
const live = (r) => r.projects.filter((p) => !["Completed", "Canceled"].includes(p.status));
const project = hits.length === 1 ? live(hits[0]).find((p) => same(p.name, PROJECT)) : undefined;
const similar = (await search({ query: KEYWORDS, database: "Dev/Issue", limit: 5 })).results;
if (project && (DISTINCT || !similar.length)) {
  await create_entities({ database: "Dev/Issue", entities: [{ ...ISSUE, "Dev/Project": project.id }] });
  const made = await query({ query: { "q/from": "Dev/Issue", "q/select": { publicId: "fibery/public-id", name: "Dev/Name" }, "q/where": ["q/and", ["=", ["Dev/Project", "fibery/id"], project.id], ["q/equals-ignoring-case?", ["Dev/Name"], ISSUE["Dev/Name"]]], "q/order-by": [[["fibery/creation-date"], "q/desc"]], "q/limit": 1 } });
  log("FILED " + JSON.stringify(made.result));
} else {
  log("NOT FILED");
  log("Similar: " + JSON.stringify(similar.map((s) => [s.publicId, s.title, s.url])));
  log("Repos and live projects: " + JSON.stringify((hits.length ? hits : repos).map((r) => [r.name, r.id, live(r).map((p) => p.name)])));
}
```

FILED: report the public id and url. NOT FILED: the log holds what you need for the second run. If a similar issue fits, update that one. Otherwise set DISTINCT to true, copy REPO and PROJECT from the log, and run it again.

When no Project fits, ask the owner whether to create one and under what name. Once they agree: `create_entities` on `Dev/Project` with `Dev/Name`, `Dev/Repo` (the repo id) and `Dev/Status`. A Project is a topic inside its Repo and carries the topic's name. Finished-only work sits in `<Repo> Archive`, status Completed.

## Find issues

By title, open only, through `query`:

```json
{"q/from":"Dev/Issue","q/select":{"publicId":"fibery/public-id","id":"fibery/id","name":"Dev/Name","state":["workflow/state","enum/name"],"project":["Dev/Project","Dev/Name"],"repo":["Dev/Project","Dev/Repo","Dev/Name"]},"q/where":["q/and",["q/contains-ignoring-case?",["Dev/Name"],"KEYWORD"],["q/not-in",["workflow/state","enum/name"],["Done","Canceled","Duplicate"]]],"q/order-by":[[["fibery/modification-date"],"q/desc"]],"q/limit":20}
```

- By number: `"q/where":["=",["fibery/public-id"],"42"]`.
- In bodies and comments too, any state: `search` `{"query":"KEYWORDS","database":"Dev/Issue"}`.

## Change an issue

- State, labels, parent: `update_entities` `{"database":"Dev/Issue","entities":[{"fibery/id":"<id>","workflow/state":"Done","Dev/Labels":{"add":["ready-for-agent"],"remove":["needs-triage"]}}]}`
- Progress and records: `add_comment` `{"database":"Dev/Issue","entityId":"<id>","content":"markdown"}`
- Description, which holds the current body and is rewritten in place: select `["Dev/Description","Collaboration~Documents/secret"]`, then load and use `read_document` and `replace_document_blocks`. `update_entities` rejects rich text.

## Fields

- Repo: `Dev/Name`, `Dev/Description`, `Dev/GitHub` (the remote URL), `Dev/Projects`.
- Project: `Dev/Name`, `Dev/Status` (Proposed by default, Planned, Active, Completed, Canceled), `Dev/Description`, `Dev/Repo` (required), `Dev/Issues`, `Dev/Documents`, `Dev/Blocked By`, `Dev/Blocking`.
- Issue: `Dev/Name`, `Dev/Description`, `Dev/Project` (required), `Dev/Labels`, `Dev/Parent Issue`, `Dev/Sub-Issues`, `Dev/Blocked By`, `Dev/Blocking`, `Dev/Documents`, `comments/comments`, `workflow/state` (Todo by default, In Progress, In Review, Duplicate, Done, Canceled).
- Document (`Dev/Document`, written records): `Dev/Name`, `Dev/Doc Type`, `Dev/Scope` (Shared, Specific, Private), `Dev/Source Path`, `Dev/Projects`, `Dev/Related Issues`.

Labels, by group:

- Triage: needs-triage, needs-info, ready-for-agent, ready-for-human, wontfix.
- Category: bug, enhancement.
- Wayfinder: wayfinder:map, wayfinder:research, wayfinder:prototype, wayfinder:grilling, wayfinder:task.
- Harbor: harbor:accepted, harbor:need-decision, harbor:need-info, harbor:rejected, harbor:for-maintainer, harbor:needs-exploration, harbor:merge-ready, harbor:changes-requested.

## Query rules

- Set a relation by the target's `fibery/id`; set selects, labels and state by option name.
- Reach a primitive subfield of every reference field in `q/select` and `q/where`: `["workflow/state","enum/name"]`.
- Filter text with `q/contains-ignoring-case?` or `q/equals-ignoring-case?`; `=` is for numbers, ids and options.
- Wrap each field path in `q/order-by` in its own array.
- Page on `hasNext`, advancing `q/offset` by your limit.
- When a call fails on an unknown field, this file is stale: read the schema with `get_databases` `{"databases":["Dev/Issue"],"forQuerying":true}` and tell the owner which line to correct.

## Done

Every issue you touch ends in its intended state: filed under the right Project with a name, state and labels; found, with its status reported; or updated, with the change recorded in a comment. Report its public id and url.
